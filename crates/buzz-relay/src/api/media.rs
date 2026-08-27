//! Blossom-compatible media upload, retrieval, and existence check handlers.
//!
//! Routes:
//!   PUT  /upload                — BUD-02 exact-byte upload (auth required)
//!   PUT  /media/upload          — temporary media-only legacy alias
//!   GET  /media/{sha256_ext}    — BUD-01 serve blob
//!   HEAD /media/{sha256_ext}    — BUD-01 existence check

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::header;
use axum::{
    extract::{FromRequestParts, Path, RawQuery, State},
    http::{request::Parts, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine;
use buzz_audit::{AuditAction, NewAuditEntry};
use buzz_core::tenant::TenantContext;
use buzz_media::{BlobDescriptor, MediaError, UploadAttribution, UploadNetworkInfo};
use buzz_provider::{
    AuthMechanism, GovernedMediaObject, MediaAccessDecision, MediaFilename, MediaObjectId,
    MediaReadDecision, MediaReadRequest, MediaResolveRequest, MediaType, MediaUploadDecision,
    MediaUploadRequest, Operation, RequestContext, ResolvedPrincipal, ResourceDescriptor,
    ResourceKind,
};
use sha2::{Digest, Sha256};

use crate::provider_gate::{
    authenticate_principal, correlation_from_event, gate_operation, named_resource,
    principal_context, resolve_http_principal, GateError,
};
use crate::state::AppState;

/// Axum extractor that validates Blossom auth, the BUD-11 hash binding, and
/// relay membership (NIP-43, when enabled) from headers BEFORE the request
/// body is read. This prevents unauthenticated clients from forcing the
/// server to buffer up to 50MB of body data.
///
/// Axum processes `FromRequestParts` extractors before `FromRequest` (body)
/// extractors, so auth rejection happens before any body buffering.
pub(crate) struct AuthenticatedUpload {
    auth_event: nostr::Event,
    /// Community resolved from the request host at extraction time (row zero for
    /// this HTTP door), identical to the WS door in `router.rs` and the bridge
    /// door in `bridge.rs`. Server-resolved, never client-supplied.
    tenant: TenantContext,
    route_mode: UploadRouteMode,
    provider_context: RequestContext,
    principal: ResolvedPrincipal,
    resource: ResourceDescriptor,
    allowed: crate::provider_gate::AllowedDecision,
    claimed_hash: [u8; 32],
    display_filename: Option<MediaFilename>,
    _upload_permit: UploadPermit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadRouteMode {
    Upload,
    LegacyMedia,
}

fn should_stream_as_video(sniff: &[u8]) -> bool {
    infer::get(sniff).is_some_and(|kind| kind.mime_type() == "video/mp4")
        || buzz_media::looks_like_iso_bmff(sniff)
}

fn upload_route_mode(path: &str) -> Result<UploadRouteMode, MediaError> {
    match path {
        "/upload" => Ok(UploadRouteMode::Upload),
        "/media/upload" => Ok(UploadRouteMode::LegacyMedia),
        _ => Err(MediaError::NotFound),
    }
}

fn governed_upload_channel(headers: &HeaderMap) -> Result<uuid::Uuid, MediaError> {
    headers
        .get(GOVERNED_MEDIA_CHANNEL_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| uuid::Uuid::parse_str(value).ok())
        .ok_or(MediaError::InsufficientScope)
}

fn governed_display_filename(headers: &HeaderMap) -> Result<Option<MediaFilename>, MediaError> {
    let Some(encoded) = headers
        .get(GOVERNED_MEDIA_FILENAME_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(None);
    };
    if encoded.is_empty() || encoded.len() > 1_024 {
        return Err(MediaError::Unauthorized);
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| MediaError::Unauthorized)?;
    let filename = String::from_utf8(bytes).map_err(|_| MediaError::Unauthorized)?;
    if filename != filename.trim() || filename.chars().any(char::is_control) {
        return Err(MediaError::Unauthorized);
    }
    MediaFilename::new(filename)
        .map(Some)
        .map_err(|_| MediaError::Unauthorized)
}

fn governed_object_locator(
    raw_query: Option<&str>,
    required: bool,
) -> Result<Option<MediaObjectId>, MediaError> {
    if !required {
        return Ok(None);
    }
    let raw_query = raw_query
        .filter(|query| !query.is_empty() && query.len() <= 512)
        .ok_or(MediaError::NotFound)?;
    let mut object = None;
    for (name, value) in url::form_urlencoded::parse(raw_query.as_bytes()) {
        if name != GOVERNED_MEDIA_OBJECT_QUERY || object.is_some() {
            return Err(MediaError::NotFound);
        }
        object = Some(MediaObjectId::new(value.into_owned()).map_err(|_| MediaError::NotFound)?);
    }
    object.map(Some).ok_or(MediaError::NotFound)
}

fn media_hash(sha256_ext: &str) -> Result<[u8; 32], MediaError> {
    let hash = sha256_ext.split('.').next().ok_or(MediaError::NotFound)?;
    hex::decode(hash)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(MediaError::NotFound)
}

struct MediaReadAuth {
    tenant: TenantContext,
    provider_context: RequestContext,
    principal: ResolvedPrincipal,
    resource: ResourceDescriptor,
    allowed: crate::provider_gate::AllowedDecision,
    object: Option<GovernedMediaObject>,
}

const GOVERNED_MEDIA_CHANNEL_HEADER: &str = "x-buzz-media-channel-id";
const GOVERNED_MEDIA_FILENAME_HEADER: &str = "x-buzz-media-filename";
const GOVERNED_MEDIA_OBJECT_QUERY: &str = "object";

const MEDIA_UPLOAD_RATE_WINDOW: Duration = Duration::from_secs(60);

struct UploadPermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    in_flight: Arc<dashmap::DashMap<crate::state::ScopedPubkeyKey, u32>>,
    key: crate::state::ScopedPubkeyKey,
}

impl Drop for UploadPermit {
    fn drop(&mut self) {
        use dashmap::mapref::entry::Entry;

        if let Entry::Occupied(mut entry) = self.in_flight.entry(self.key) {
            if *entry.get() <= 1 {
                entry.remove();
            } else {
                *entry.get_mut() -= 1;
            }
        }
    }
}

fn upload_rate_limited(
    state: &AppState,
    community_id: buzz_core::CommunityId,
    pubkey: &nostr::PublicKey,
) -> bool {
    let key = (community_id, pubkey.to_bytes());
    let now = Instant::now();
    let limit = state.config.media_uploads_per_minute;
    let mut entry = state
        .media_upload_rate_limiter
        .entry(key)
        .or_insert((0, now));
    let (count, window_start) = entry.value_mut();
    if now.duration_since(*window_start) >= MEDIA_UPLOAD_RATE_WINDOW {
        *count = 1;
        *window_start = now;
        return false;
    }
    if *count >= limit {
        return true;
    }
    *count += 1;
    false
}

fn acquire_upload_permit(
    state: &AppState,
    community_id: buzz_core::CommunityId,
    pubkey: &nostr::PublicKey,
) -> Result<UploadPermit, MediaError> {
    let global = state
        .media_upload_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| MediaError::UploadConcurrencyLimitReached)?;

    let key = (community_id, pubkey.to_bytes());
    let mut in_flight = state.media_uploads_in_flight.entry(key).or_insert(0);
    if *in_flight >= state.config.media_max_concurrent_uploads_per_pubkey {
        return Err(MediaError::UploadConcurrencyLimitReached);
    }
    *in_flight += 1;
    drop(in_flight);

    Ok(UploadPermit {
        _global: global,
        in_flight: Arc::clone(&state.media_uploads_in_flight),
        key,
    })
}

fn provider_media_error(error: GateError) -> MediaError {
    match error {
        GateError::Provider(_) => MediaError::ServiceUnavailable,
        GateError::Revoked { .. } => MediaError::TokenRevoked,
        GateError::Denied { .. } => MediaError::InsufficientScope,
        // Media authorization does not execute content admission. Treat this
        // impossible provider outcome as a fail-closed dependency fault rather
        // than misreporting it as authentication or mutating media bytes.
        GateError::RemediationRequired { .. } => MediaError::ServiceUnavailable,
        GateError::InvalidAssertion | GateError::InvalidContext => MediaError::Unauthorized,
    }
}

impl FromRequestParts<Arc<AppState>> for AuthenticatedUpload {
    type Rejection = MediaError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let headers = &parts.headers;

        // 1. Row zero: bind this upload to its community from the request host,
        // identical to the WS door in `router.rs` and the bridge door in
        // `bridge.rs`. Fail-closed: an unmapped host or lookup failure is a
        // generic `NotFound` (404) — never a default tenant, never echoing the
        // host, so an unauthenticated caller cannot probe which communities
        // exist on this deployment.
        //
        // This MUST run before Blossom auth verification (step 2) so the
        // `server`-tag check validates against the *bound tenant host*, not a
        // process-global domain — a relay process serves many tenant hosts, and
        // the stock CLI tags its own configured relay host (conformance row 52).
        // Binding only reads the Host header — no request body is buffered — so
        // doing it first preserves the pre-body auth-rejection guarantee.
        let raw_host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let tenant = crate::tenant::bind_community(&state.db, raw_host)
            .await
            .map_err(|_| MediaError::NotFound)?;

        let route_mode = upload_route_mode(parts.uri.path())?;

        // 2. Extract and validate Blossom auth event against the bound host.
        let auth_event = extract_blossom_auth(headers)?;
        // Use the permissive window (3600s) here because we don't know the
        // content type yet.  The upload functions re-verify with the correct
        // per-type window (600s for images, 3600s for video) after the body
        // has been consumed and the SHA-256 computed.
        buzz_media::auth::verify_blossom_auth_event(&auth_event, Some(tenant.host()), 3600)?;

        // 3. Require X-SHA-256 header (BUD-11: mandatory for PUT /upload)
        let claimed_hash = headers
            .get("x-sha-256")
            .and_then(|v| v.to_str().ok())
            .ok_or(MediaError::MissingTag("x-sha-256"))?;

        // Validate format: exactly 64 lowercase hex characters
        if claimed_hash.len() != 64
            || !claimed_hash
                .chars()
                .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
        {
            return Err(MediaError::HashMismatch);
        }

        // 4. Validate X-SHA-256 matches at least one x tag in the auth event
        let has_matching_x = auth_event
            .tags
            .iter()
            .any(|tag| tag.kind().to_string() == "x" && (tag.content() == Some(claimed_hash)));
        if !has_matching_x {
            return Err(MediaError::HashMismatch);
        }
        let claimed_hash_bytes = hex::decode(claimed_hash)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(MediaError::HashMismatch)?;
        let governed_media = state.providers.media_lifecycle.is_some();
        let channel_id = if governed_media {
            Some(governed_upload_channel(headers)?)
        } else {
            None
        };
        let display_filename = if governed_media {
            governed_display_filename(headers)?
        } else {
            None
        };

        let correlation_id = correlation_from_event(&auth_event);
        let principal = resolve_http_principal(
            state,
            &tenant,
            correlation_id,
            Some(&auth_event),
            auth_event.pubkey,
            &[buzz_auth::Scope::FilesWrite],
            AuthMechanism::Blossom,
        )
        .await
        .map_err(provider_media_error)?;
        let provider_context = principal_context(&principal, correlation_id, None);
        authenticate_principal(
            state,
            provider_context.clone(),
            principal.clone(),
            Some(auth_event.id.to_bytes()),
        )
        .await
        .map_err(provider_media_error)?;
        let resource = named_resource(
            &provider_context,
            ResourceKind::Media,
            format!("media:{claimed_hash}"),
            channel_id,
        )
        .map_err(provider_media_error)?;
        let allowed = gate_operation(
            state,
            provider_context.clone(),
            principal.clone(),
            Operation::MediaWrite,
            resource.clone(),
            Some(auth_event.id.to_bytes()),
            "media_write_allowed",
        )
        .await
        .map_err(provider_media_error)?;
        if governed_media && allowed.resource_projection.is_none() {
            return Err(MediaError::ServiceUnavailable);
        }

        // 5. Relay membership gate (NIP-43). Blossom auth proves the signer
        // authorized this exact upload hash for this server; NIP-43 answers
        // whether that Nostr key may use this community's media store. This is
        // the only upload authority: independent of bearer-token / api_tokens
        // storage and of `require_auth_token` (which governs the REST API, not
        // media). On open relays (membership disabled) any valid Blossom signer
        // may upload, matching the WS door's admission policy.
        let auth_tag = headers.get("x-auth-tag").and_then(|v| v.to_str().ok());
        crate::api::relay_members::enforce_relay_membership(
            state,
            tenant.community(),
            auth_event.pubkey.as_bytes(),
            auth_tag,
        )
        .await
        .map_err(|_| MediaError::RelayMembershipRequired)?;

        if upload_rate_limited(state, tenant.community(), &auth_event.pubkey) {
            metrics::counter!("buzz_media_upload_rejections_total", "reason" => "rate_limit")
                .increment(1);
            return Err(MediaError::UploadRateLimitExceeded);
        }
        let upload_permit = acquire_upload_permit(state, tenant.community(), &auth_event.pubkey)
            .inspect_err(|_| {
                metrics::counter!("buzz_media_upload_rejections_total", "reason" => "concurrency")
                    .increment(1);
            })?;

        Ok(AuthenticatedUpload {
            auth_event,
            tenant,
            route_mode,
            provider_context,
            principal,
            resource,
            allowed,
            claimed_hash: claimed_hash_bytes,
            display_filename,
            _upload_permit: upload_permit,
        })
    }
}

/// Build per-event upload attribution when upload records are enabled
/// (`BUZZ_MEDIA_UPLOAD_RECORDS`). Returns `None` when the feature is off —
/// the upload pipeline then writes no `_uploads/` record at all.
///
/// - `uploader_name` is the uploader's current display name in the bound
///   community (best-effort label; lookup failure degrades to absent).
/// - `net.ip` is read from the operator-configured trusted edge header
///   (`BUZZ_MEDIA_UPLOAD_IP_HEADER`) and validated as a public IP —
///   fail-empty: missing/malformed/non-public values record nothing. The
///   socket address is never used; behind a sidecar it is meaningless, and a
///   wrong address is worse than none.
/// - `net.port` (optional companion header) is only kept alongside a valid IP.
async fn upload_attribution(
    state: &AppState,
    auth: &AuthenticatedUpload,
    headers: &HeaderMap,
) -> Option<UploadAttribution> {
    let cfg = &state.config.media;
    if !cfg.upload_records_enabled {
        return None;
    }

    let uploader_name = state
        .db
        .get_user(auth.tenant.community(), &auth.auth_event.pubkey.to_bytes())
        .await
        .ok()
        .flatten()
        .and_then(|profile| profile.display_name)
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty());

    let header_value = |name: &Option<String>| {
        name.as_deref()
            .and_then(|h| headers.get(h))
            .and_then(|v| v.to_str().ok())
    };
    let ip = header_value(&cfg.upload_ip_header).and_then(buzz_media::parse_public_ip);
    let port = ip.and(header_value(&cfg.upload_port_header).and_then(buzz_media::parse_port));

    Some(UploadAttribution {
        uploader_name,
        net: UploadNetworkInfo { ip, port },
    })
}

fn serving_write_error(error: anyhow::Error) -> MediaError {
    if buzz_deletion::ServingWriteGuard::acquisition_is_fenced(&error) {
        MediaError::CommunityWriteFenced
    } else {
        MediaError::ServiceUnavailable
    }
}

fn serving_lease_lost(error: anyhow::Error) -> MediaError {
    tracing::warn!(%error, "media serving-write lease lost");
    MediaError::ServiceUnavailable
}

struct ValidatedGovernedUpload {
    media_type: String,
    extension: String,
}

async fn validate_governed_upload(
    bytes: Arc<[u8]>,
    config: buzz_media::MediaConfig,
) -> Result<ValidatedGovernedUpload, MediaError> {
    tokio::task::spawn_blocking(move || {
        if should_stream_as_video(&bytes[..bytes.len().min(4096)]) {
            use std::io::Write;

            let mut file = tempfile::NamedTempFile::new()
                .map_err(|error| MediaError::Io(error.to_string()))?;
            file.write_all(&bytes)
                .map_err(|error| MediaError::Io(error.to_string()))?;
            buzz_media::validate_video_file(file.path(), &config)?;
            return Ok(ValidatedGovernedUpload {
                media_type: "video/mp4".to_string(),
                extension: "mp4".to_string(),
            });
        }

        let sniffed = infer::get(&bytes);
        if sniffed.is_some_and(|kind| kind.mime_type().starts_with("image/")) {
            let media_type = buzz_media::validation::validate_content(&bytes, &config)?;
            let extension = buzz_media::validation::mime_to_ext(&media_type).to_string();
            return Ok(ValidatedGovernedUpload {
                media_type,
                extension,
            });
        }

        let (media_type, _extension) =
            buzz_media::validation::validate_file_content(&bytes, &config)?;
        Ok(ValidatedGovernedUpload {
            media_type,
            extension: "bin".to_string(),
        })
    })
    .await
    .map_err(|_| MediaError::Internal)?
}

async fn upload_governed_blob(
    state: &AppState,
    auth: AuthenticatedUpload,
    body: axum::body::Body,
) -> Result<Json<BlobDescriptor>, MediaError> {
    let lifecycle = state
        .providers
        .media_lifecycle
        .as_ref()
        .ok_or(MediaError::ServiceUnavailable)?;
    let max = lifecycle.max_upload_bytes();
    let max_usize = usize::try_from(max).map_err(|_| MediaError::ServiceUnavailable)?;
    let bytes = axum::body::to_bytes(body, max_usize)
        .await
        .map_err(|_| MediaError::FileTooLarge { size: 0, max })?;
    if bytes.is_empty() {
        return Err(MediaError::UnknownContentType);
    }
    let actual_hash: [u8; 32] = Sha256::digest(&bytes).into();
    if actual_hash != auth.claimed_hash {
        return Err(MediaError::HashMismatch);
    }
    let bytes: Arc<[u8]> = Arc::from(bytes.to_vec());
    let validated =
        validate_governed_upload(Arc::clone(&bytes), state.config.media.clone()).await?;
    if auth.route_mode == UploadRouteMode::LegacyMedia
        && !validated.media_type.starts_with("image/")
        && !validated.media_type.starts_with("video/")
    {
        return Err(MediaError::DisallowedContentType(validated.media_type));
    }
    let auth_window = if validated.media_type.starts_with("video/") {
        3600
    } else {
        600
    };
    buzz_media::auth::verify_blossom_auth_event(
        &auth.auth_event,
        Some(auth.tenant.host()),
        auth_window,
    )?;

    let display_filename = match auth.display_filename {
        Some(filename) => filename,
        None => MediaFilename::new(format!("upload.{}", validated.extension))
            .map_err(|_| MediaError::Internal)?,
    };
    let media_type =
        MediaType::new(validated.media_type.clone()).map_err(|_| MediaError::ServiceUnavailable)?;
    let expected_channel_id = auth
        .resource
        .channel_id
        .ok_or(MediaError::ServiceUnavailable)?;
    let expected_content_length = bytes.len() as u64;
    let expected_filename = display_filename.clone();
    let resource_projection = auth
        .allowed
        .resource_projection
        .clone()
        .ok_or(MediaError::ServiceUnavailable)?;
    let decision = lifecycle
        .upload(&MediaUploadRequest {
            context: auth.provider_context,
            principal: auth.principal,
            resource: auth.resource,
            authorization_decision_id: auth.allowed.decision_id,
            resource_projection,
            content_sha256: actual_hash,
            bytes,
            media_type,
            display_filename,
        })
        .await
        .map_err(|_| MediaError::ServiceUnavailable)?;
    let object = match decision {
        MediaUploadDecision::Released(object) => object,
        MediaUploadDecision::Rejected { .. } => return Err(MediaError::InsufficientScope),
    };
    object
        .validate_version()
        .map_err(|_| MediaError::ServiceUnavailable)?;
    if object.channel_id != expected_channel_id
        || object.content_sha256 != actual_hash
        || object.content_length != expected_content_length
        || object.media_type.as_str() != validated.media_type
        || object.display_filename != expected_filename
    {
        return Err(MediaError::ServiceUnavailable);
    }
    let base = media_base_url_for_tenant(&state.config.relay_url, auth.tenant.host());
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(GOVERNED_MEDIA_OBJECT_QUERY, object.object_id.as_str())
        .finish();
    let descriptor = BlobDescriptor {
        url: format!(
            "{base}/{}.{}?{query}",
            hex::encode(object.content_sha256),
            validated.extension
        ),
        sha256: hex::encode(object.content_sha256),
        size: object.content_length,
        mime_type: object.media_type.as_str().to_owned(),
        uploaded: object.uploaded_at_unix_ms / 1_000,
        dim: None,
        blurhash: None,
        thumb: None,
        duration: None,
    };
    metrics::counter!("buzz_media_governed_operations_total", "operation" => "upload", "outcome" => "released")
        .increment(1);
    Ok(Json(descriptor))
}

/// PUT `/upload` or the temporary media-only `/media/upload` alias.
///
/// Auth is validated via the [`AuthenticatedUpload`] extractor BEFORE the body
/// is read, preventing unauthenticated clients from forcing body buffering.
// AuthenticatedUpload is pub(crate) — it's an internal extractor type, never
// exposed outside this crate. The warning is benign: axum resolves it at
// compile time via trait bounds, not by name.
#[allow(private_interfaces)]
///
/// Expects:
///   - `Authorization: Nostr <base64(kind:24242 event)>` — Blossom auth
///   - `X-SHA-256: <hex>` — Required per BUD-11
///   - `Content-Type` is advisory only; a bounded body prefix selects the
///     streaming video path from actual bytes
///   - Raw binary body (the file bytes)
///
/// Returns a [`BlobDescriptor`] JSON on success.
// TODO(v2): Add persistent per-pubkey storage quotas. Admission limits below
// bound active parser/storage work, but they do not cap durable bytes stored.
pub async fn upload_blob(
    State(state): State<Arc<AppState>>,
    auth: AuthenticatedUpload,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Result<Json<BlobDescriptor>, MediaError> {
    if state.providers.media_lifecycle.is_some() {
        let serving_write = buzz_deletion::acquire_serving_write(
            &state.db,
            auth.tenant.community(),
            "governed_media_upload",
        )
        .await
        .map_err(serving_write_error)?;
        return serving_write
            .protect(upload_governed_blob(&state, auth, body))
            .await
            .map_err(serving_lease_lost)?;
    }
    let attribution = upload_attribution(&state, &auth, &headers).await;

    let serving_write =
        buzz_deletion::acquire_serving_write(&state.db, auth.tenant.community(), "media_upload")
            .await
            .map_err(serving_write_error)?;

    if auth.route_mode == UploadRouteMode::LegacyMedia {
        metrics::counter!("buzz_media_legacy_upload_route_total").increment(1);
    }

    // Probe actual bytes without trusting Content-Type. Keep the chunks used
    // for the bounded probe and replay them into the selected pipeline so the
    // stored/hash-verified body remains byte-identical.
    use futures_util::StreamExt;
    const SNIFF_BYTES: usize = 4096;
    let mut source = body.into_data_stream();
    let mut replay_chunks = Vec::new();
    let mut sniff = Vec::with_capacity(SNIFF_BYTES);
    while sniff.len() < SNIFF_BYTES {
        match source.next().await {
            Some(Ok(chunk)) => {
                let needed = SNIFF_BYTES - sniff.len();
                sniff.extend_from_slice(&chunk[..chunk.len().min(needed)]);
                replay_chunks.push(chunk);
            }
            Some(Err(error)) => return Err(MediaError::Io(error.to_string())),
            None => break,
        }
    }
    let replay = futures_util::stream::iter(replay_chunks.into_iter().map(Ok)).chain(source);

    serving_write.verify().await.map_err(serving_lease_lost)?;

    let mut descriptor = serving_write
        .protect(async {
            Ok(if should_stream_as_video(&sniff) {
                // Video path: stream body directly to disk — never fully buffered in RAM.
                let content_length = headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());
                buzz_media::process_video_upload(
                    &state.media_storage,
                    &state.config.media,
                    &auth.tenant,
                    &auth.auth_event,
                    replay,
                    content_length,
                    attribution,
                )
                .await?
            } else {
                // Non-video path: buffer the body (bounded by the larger of the image
                // and generic-file caps), then decide image-vs-generic by sniffed MIME.
                // Images go through the thumbnailing pipeline; non-media attachments
                // (docs, archives, text, data) take the generic file path and are
                // served as downloads. Recognized audio/video cannot fall through it.
                let max = state
                    .config
                    .media
                    .max_image_bytes
                    .max(state.config.media.max_file_bytes);
                let bytes =
                    axum::body::to_bytes(axum::body::Body::from_stream(replay), max as usize)
                        .await
                        .map_err(|_| MediaError::FileTooLarge { size: 0, max })?;

                let is_image = matches!(
                    infer::get(&bytes).map(|t| t.mime_type()),
                    Some("image/jpeg" | "image/png" | "image/gif" | "image/webp")
                );

                if is_image {
                    buzz_media::process_upload(
                        &state.media_storage,
                        &state.config.media,
                        &auth.tenant,
                        &auth.auth_event,
                        bytes,
                        attribution,
                    )
                    .await?
                } else if auth.route_mode == UploadRouteMode::LegacyMedia {
                    let mime = infer::get(&bytes)
                        .map(|kind| kind.mime_type().to_string())
                        .unwrap_or_else(|| "application/octet-stream".to_string());
                    return Err(MediaError::DisallowedContentType(mime));
                } else {
                    buzz_media::process_file_upload(
                        &state.media_storage,
                        &state.config.media,
                        &auth.tenant,
                        &auth.auth_event,
                        bytes,
                        attribution,
                    )
                    .await?
                }
            })
        })
        .await
        .map_err(|error| {
            if buzz_deletion::ServingWriteGuard::is_lease_lost(&error) {
                serving_lease_lost(error)
            } else {
                match error.downcast::<MediaError>() {
                    Ok(error) => error,
                    Err(_) => MediaError::Internal,
                }
            }
        })??;

    rewrite_descriptor_urls_for_tenant(
        &mut descriptor,
        &state.config.relay_url,
        auth.tenant.host(),
    );

    // Normalize MIME to a known set to bound label cardinality.
    let mime_label = match descriptor.mime_type.as_str() {
        "image/jpeg" | "image/png" | "image/gif" | "image/webp" | "video/mp4" => {
            &descriptor.mime_type
        }
        _ => "other",
    };
    metrics::counter!(
        "buzz_media_uploads_total",
        "mime" => mime_label.to_owned(),
        "community" => auth.tenant.host().to_owned()
    )
    .increment(1);

    // Audit via bounded channel — same pattern as event audit.
    if let Some(audit_tx) = &state.audit_tx {
        let desc = descriptor.clone();
        if let Err(e) = audit_tx
            .send(NewAuditEntry {
                community_id: auth.tenant.community(),
                action: AuditAction::MediaUploaded,
                actor_pubkey: Some(auth.auth_event.pubkey.to_bytes().to_vec()),
                object_id: Some(desc.sha256.clone()),
                detail: serde_json::json!({
                    "sha256": desc.sha256,
                    "size": desc.size,
                    "mime": desc.mime_type,
                }),
            })
            .await
        {
            tracing::error!("Media audit channel closed — entry lost: {e}");
            metrics::counter!("buzz_audit_send_errors_total").increment(1);
        }
    }

    serving_write.finish().await.map_err(serving_lease_lost)?;
    Ok(Json(descriptor))
}

pub(crate) fn media_base_url_for_tenant(config_relay_url: &str, tenant_host: &str) -> String {
    let scheme = if config_relay_url.trim_start().starts_with("wss://")
        || config_relay_url.trim_start().starts_with("https://")
    {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{tenant_host}/media")
}

fn rewrite_descriptor_urls_for_tenant(
    descriptor: &mut BlobDescriptor,
    config_relay_url: &str,
    tenant_host: &str,
) {
    let base = media_base_url_for_tenant(config_relay_url, tenant_host);
    let ext = descriptor
        .url
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| is_safe_ext(ext))
        .unwrap_or("bin");
    descriptor.url = format!("{base}/{}.{ext}", descriptor.sha256);
    if descriptor.thumb.is_some() {
        descriptor.thumb = Some(format!("{base}/{}.thumb.jpg", descriptor.sha256));
    }
}

async fn bind_media_read_tenant(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<TenantContext, MediaError> {
    let raw_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    crate::tenant::bind_community(&state.db, raw_host)
        .await
        .map_err(|_| MediaError::NotFound)
}

async fn authenticate_media_read(
    state: &AppState,
    headers: &HeaderMap,
    sha256_ext: &str,
    object_id: Option<MediaObjectId>,
) -> Result<MediaReadAuth, MediaError> {
    let tenant = bind_media_read_tenant(state, headers).await?;

    let auth_event = extract_blossom_auth(headers)?;
    let sha256 = sha256_ext.split('.').next().unwrap_or(sha256_ext);
    buzz_media::auth::verify_blossom_get_auth(&auth_event, sha256, Some(tenant.host()), 3600)?;

    let correlation_id = correlation_from_event(&auth_event);
    let principal = resolve_http_principal(
        state,
        &tenant,
        correlation_id,
        Some(&auth_event),
        auth_event.pubkey,
        &[buzz_auth::Scope::FilesRead],
        AuthMechanism::Blossom,
    )
    .await
    .map_err(provider_media_error)?;
    let provider_context = principal_context(&principal, correlation_id, None);
    authenticate_principal(
        state,
        provider_context.clone(),
        principal.clone(),
        Some(auth_event.id.to_bytes()),
    )
    .await
    .map_err(provider_media_error)?;
    let object = match state.providers.media_lifecycle.as_ref() {
        Some(lifecycle) => {
            let object_id = object_id.ok_or(MediaError::NotFound)?;
            let object = lifecycle
                .resolve(&MediaResolveRequest {
                    context: provider_context.clone(),
                    content_sha256: media_hash(sha256_ext)?,
                    object_id,
                })
                .await
                .map_err(|_| MediaError::ServiceUnavailable)?
                .ok_or(MediaError::NotFound)?;
            object
                .validate_version()
                .map_err(|_| MediaError::ServiceUnavailable)?;
            if !governed_media_path_matches(sha256_ext, &object) {
                return Err(MediaError::NotFound);
            }
            Some(object)
        }
        None => None,
    };
    let resource = named_resource(
        &provider_context,
        ResourceKind::Media,
        format!("media:{sha256}"),
        object.as_ref().map(|object| object.channel_id),
    )
    .map_err(provider_media_error)?;
    let allowed = gate_operation(
        state,
        provider_context.clone(),
        principal.clone(),
        Operation::MediaRead,
        resource.clone(),
        Some(auth_event.id.to_bytes()),
        "media_read_allowed",
    )
    .await
    .map_err(provider_media_error)?;
    if object.is_some() && allowed.resource_projection.is_none() {
        return Err(MediaError::ServiceUnavailable);
    }

    let auth_tag = headers.get("x-auth-tag").and_then(|v| v.to_str().ok());
    crate::api::relay_members::enforce_relay_membership(
        state,
        tenant.community(),
        auth_event.pubkey.as_bytes(),
        auth_tag,
    )
    .await
    .map_err(|_| MediaError::RelayMembershipRequired)?;

    Ok(MediaReadAuth {
        tenant,
        provider_context,
        principal,
        resource,
        allowed,
        object,
    })
}

fn governed_media_path_matches(path: &str, object: &GovernedMediaObject) -> bool {
    if path.ends_with(".thumb.jpg") {
        return false;
    }
    let mut parts = path.split('.');
    let hash = parts.next().unwrap_or_default();
    let extension = parts.next();
    if parts.next().is_some() || hash != hex::encode(object.content_sha256) {
        return false;
    }
    let expected_extension = buzz_media::validation::mime_to_ext(object.media_type.as_str());
    extension.is_none_or(|extension| extension == expected_extension)
}

fn blob_cache_control() -> &'static str {
    "private, max-age=31536000, immutable"
}

/// Whether a path-segment extension is a safe token.
///
/// The sidecar's `ext` field is the *authoritative* extension — the serve and
/// resolve paths always compare the requested ext against it. This check is a
/// cheap structural gate to reject obviously hostile path segments (traversal,
/// overlong, non-alphanumeric) before any storage lookup. Accepts 1–8 lowercase
/// alphanumeric chars, which covers every extension the generic file path emits
/// (jpg, png, mp4, pdf, docx, xlsx, tar, 7z, mp3, flac, json, bin, …).
pub(crate) fn is_safe_ext(ext: &str) -> bool {
    !ext.is_empty() && ext.len() <= 8 && ext.chars().all(|c| matches!(c, 'a'..='z' | '0'..='9'))
}

/// Validate that `sha256_ext` is a safe path segment.
///
/// Accepted forms (max 3 segments):
///   - `{sha256}`                   — bare 64-char lowercase hex
///   - `{sha256}.{ext}`             — hash + extension
///   - `{sha256}.thumb.jpg`          — hash + thumb variant (always JPEG)
///
/// `{ext}` must be a safe token (see [`is_safe_ext`]); the sidecar comparison
/// downstream enforces the actual canonical extension.
/// Rejects path traversal, leading underscores, and any non-hex first segment.
fn validate_media_path(sha256_ext: &str) -> Result<(), MediaError> {
    let segments: Vec<&str> = sha256_ext.split('.').collect();

    // 1–3 segments only (hash, optional thumb, optional ext)
    if segments.is_empty() || segments.len() > 3 {
        return Err(MediaError::NotFound);
    }

    // First segment must be exactly 64 lowercase hex chars (SHA-256)
    let hash = segments[0];
    if hash.len() != 64 || !hash.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        return Err(MediaError::NotFound);
    }

    // Validate remaining segments
    match segments.len() {
        1 => {} // bare hash — ok
        2 => {
            // {hash}.{ext}
            if !is_safe_ext(segments[1]) {
                return Err(MediaError::NotFound);
            }
        }
        3 => {
            // {hash}.thumb.jpg — thumbnails are always JPEG
            if segments[1] != "thumb" || segments[2] != "jpg" {
                return Err(MediaError::NotFound);
            }
        }
        _ => return Err(MediaError::NotFound),
    }

    Ok(())
}

/// Maximum bytes returned in a single 206 range response (16 MiB).
///
/// Caps memory per request and prevents clients from using range requests to
/// bypass the intent of chunked delivery. Clients that need more simply issue
/// additional range requests.
const MAX_RANGE_CHUNK: u64 = 16 * 1024 * 1024;

fn governed_media_read_request(auth: &MediaReadAuth) -> Result<MediaReadRequest, MediaError> {
    Ok(MediaReadRequest {
        context: auth.provider_context.clone(),
        principal: auth.principal.clone(),
        resource: auth.resource.clone(),
        authorization_decision_id: auth.allowed.decision_id.clone(),
        resource_projection: auth
            .allowed
            .resource_projection
            .clone()
            .ok_or(MediaError::ServiceUnavailable)?,
        object: auth.object.clone().ok_or(MediaError::NotFound)?,
    })
}

fn governed_media_response(
    object: &GovernedMediaObject,
    bytes: Arc<[u8]>,
    headers: &HeaderMap,
) -> Result<Response, MediaError> {
    if bytes.len() as u64 != object.content_length
        || <[u8; 32]>::from(Sha256::digest(bytes.as_ref())) != object.content_sha256
    {
        return Err(MediaError::ServiceUnavailable);
    }
    let content_type = object.media_type.as_str();
    let disposition = if buzz_media::serve_inline(content_type) {
        "inline"
    } else {
        "attachment"
    };
    let total = object.content_length;
    let range = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.contains(','));
    let response = match range {
        None => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, total.to_string())
            .header(header::CONTENT_DISPOSITION, disposition)
            .header(header::CACHE_CONTROL, "private, no-store")
            .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header("cross-origin-resource-policy", "same-origin")
            .header(header::ACCEPT_RANGES, "bytes")
            .body(axum::body::Body::from(bytes.to_vec()))
            .map_err(|_| MediaError::Internal)?,
        Some(range) => match parse_byte_range(range, total) {
            Some((start, _)) if start >= total => Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                .body(axum::body::Body::empty())
                .map_err(|_| MediaError::Internal)?,
            Some((start, end)) => {
                let end = end
                    .min(start.saturating_add(MAX_RANGE_CHUNK - 1))
                    .min(total.saturating_sub(1));
                let start_index = usize::try_from(start).map_err(|_| MediaError::Internal)?;
                let end_index = usize::try_from(end).map_err(|_| MediaError::Internal)?;
                let chunk = bytes
                    .get(start_index..=end_index)
                    .ok_or(MediaError::Internal)?
                    .to_vec();
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_TYPE, content_type)
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{end}/{total}"),
                    )
                    .header(header::CONTENT_LENGTH, chunk.len().to_string())
                    .header(header::CONTENT_DISPOSITION, disposition)
                    .header(header::CACHE_CONTROL, "private, no-store")
                    .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'")
                    .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .header("cross-origin-resource-policy", "same-origin")
                    .header(header::ACCEPT_RANGES, "bytes")
                    .body(axum::body::Body::from(chunk))
                    .map_err(|_| MediaError::Internal)?
            }
            None => Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                .body(axum::body::Body::empty())
                .map_err(|_| MediaError::Internal)?,
        },
    };
    Ok(response)
}

/// GET /media/{sha256_ext} — Blossom BUD-01 serve blob, with HTTP 206 range support.
///
/// `sha256_ext` is either:
///   - `<sha256>.<ext>` — direct key (e.g. `abc123.jpg`)
///   - `<sha256>` — bare hash; extension resolved from sidecar
///   - `<sha256>.thumb.jpg` — thumbnail variant
///
/// Range request behaviour (RFC 9110 §14.2):
///   - No `Range` header → 200 with full body
///   - `Range: bytes=START-END` → 206 with slice; `Content-Range: bytes START-END/TOTAL`
///   - Unsatisfiable range (start ≥ total) → 416 with `Content-Range: bytes */TOTAL`
///   - Suffix ranges (`bytes=-N`) → 206 with last N bytes (RFC 9110 §14.1.2)
///   - Chunk capped at 16 MiB; clients request additional ranges for the rest
///
/// All responses include `Accept-Ranges: bytes` so video players know seeking is supported.
pub async fn get_blob(
    State(state): State<Arc<AppState>>,
    Path(sha256_ext): Path<String>,
    RawQuery(raw_query): RawQuery,
    req_headers: HeaderMap,
) -> Result<Response, MediaError> {
    validate_media_path(&sha256_ext)?;
    let locator = governed_object_locator(
        raw_query.as_deref(),
        state.providers.media_lifecycle.is_some(),
    )?;
    let media_auth = authenticate_media_read(&state, &req_headers, &sha256_ext, locator).await?;
    if let Some(lifecycle) = state.providers.media_lifecycle.as_ref() {
        let request = governed_media_read_request(&media_auth)?;
        return match lifecycle.read(&request).await {
            Ok(MediaReadDecision::Ready(bytes)) => {
                metrics::counter!("buzz_media_governed_operations_total", "operation" => "read", "outcome" => "ready")
                    .increment(1);
                governed_media_response(&request.object, bytes, &req_headers)
            }
            Ok(MediaReadDecision::NotFound | MediaReadDecision::Rejected) => {
                Err(MediaError::NotFound)
            }
            Err(_) => Err(MediaError::ServiceUnavailable),
        };
    }
    serve_blob_for_tenant(&state, &media_auth.tenant, &sha256_ext, &req_headers).await
}

/// Serve a validated blob from an already-authorized tenant context.
///
/// This is the common byte-serving mechanism for Blossom reads and narrowly
/// scoped internal readers. Callers must establish their own authorization
/// before entering this function; the tenant is never derived from client input.
pub(crate) async fn serve_blob_for_tenant(
    state: &AppState,
    tenant: &TenantContext,
    sha256_ext: &str,
    req_headers: &HeaderMap,
) -> Result<Response, MediaError> {
    if state.providers.media_lifecycle.is_some() {
        return Err(MediaError::NotFound);
    }
    validate_media_path(sha256_ext)?;
    let cache_control = blob_cache_control();

    // Sidecar gate FIRST — reject before any blob I/O. Storage is not authoritative.
    let content_type = if sha256_ext.ends_with(".thumb.jpg") {
        let parent_hash = sha256_ext.strip_suffix(".thumb.jpg").unwrap_or(sha256_ext);
        let _ = state
            .media_storage
            .read_sidecar_mime(tenant, parent_hash)
            .await
            .ok_or(MediaError::NotFound)?;
        "image/jpeg".to_string()
    } else {
        // For explicit paths (hash.ext), verify the requested extension matches
        // the sidecar's canonical extension — sidecar is authoritative.
        let sidecar_mime = state
            .media_storage
            .read_sidecar_mime(tenant, sha256_ext)
            .await
            .ok_or(MediaError::NotFound)?;
        if sha256_ext.contains('.') {
            let requested_ext = sha256_ext.rsplit('.').next().unwrap_or("");
            let sidecar = state
                .media_storage
                .get_sidecar(tenant, sha256_ext.split('.').next().unwrap_or(sha256_ext))
                .await
                .map_err(|_| MediaError::NotFound)?;
            if requested_ext != sidecar.ext {
                return Err(MediaError::NotFound);
            }
        }
        sidecar_mime
    };

    // Images and video render inline; generic files force download. This is the
    // primary defence for non-previewable types — combined with `nosniff` and
    // `CSP: default-src 'none'`, an attachment disposition prevents an uploaded
    // file from ever executing or rendering as active content in the client.
    let disposition = if buzz_media::serve_inline(&content_type) {
        "inline"
    } else {
        "attachment"
    };

    let key = resolve_s3_key(&state.media_storage, tenant, sha256_ext).await?;

    // Parse optional Range header.
    let range_header = req_headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());

    // Extract single-range value, if present. Multi-range (comma-separated) is
    // unsupported — we ignore it and serve the full body per RFC 9110 §14.2.
    let single_range = range_header.filter(|r| !r.contains(','));

    match single_range {
        None => {
            // Full response — 200 OK. Stream from S3 — never loads full blob into RAM.
            let total = state
                .media_storage
                .head_with_metadata(&key)
                .await?
                .ok_or(MediaError::NotFound)?
                .size;
            let stream = state.media_storage.get_stream(&key).await?;
            let resp = axum::response::Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, &content_type)
                .header(header::CONTENT_LENGTH, total.to_string())
                .header(header::CONTENT_DISPOSITION, disposition)
                .header(header::CACHE_CONTROL, cache_control)
                .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'")
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .header(header::ACCEPT_RANGES, "bytes")
                .body(axum::body::Body::from_stream(stream))
                .map_err(|_| MediaError::Internal)?;
            Ok(resp)
        }
        Some(range_str) => {
            // S3-native single-range response, capped to bound request memory.
            let total = state
                .media_storage
                .head_with_metadata(&key)
                .await?
                .ok_or(MediaError::NotFound)?
                .size;

            let parsed = parse_byte_range(&range_str, total);
            match parsed {
                Some((start, end)) => {
                    if start >= total {
                        return axum::response::Response::builder()
                            .status(StatusCode::RANGE_NOT_SATISFIABLE)
                            .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                            .body(axum::body::Body::empty())
                            .map_err(|_| MediaError::Internal);
                    }

                    let end = end.min(total.saturating_sub(1));
                    let end = end
                        .min(start.saturating_add(MAX_RANGE_CHUNK - 1))
                        .min(total.saturating_sub(1));
                    let chunk = state.media_storage.get_range(&key, start, end).await?;
                    let content_range = format!("bytes {start}-{end}/{total}");

                    Ok(axum::response::Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(header::CONTENT_TYPE, &content_type)
                        .header(header::CONTENT_RANGE, content_range)
                        .header(header::CONTENT_LENGTH, chunk.len().to_string())
                        .header(header::CONTENT_DISPOSITION, disposition)
                        .header(header::ACCEPT_RANGES, "bytes")
                        .header(header::CACHE_CONTROL, cache_control)
                        .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'")
                        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                        .body(axum::body::Body::from(chunk))
                        .map_err(|_| MediaError::Internal)?)
                }
                None => Ok(axum::response::Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                    .body(axum::body::Body::empty())
                    .map_err(|_| MediaError::Internal)?),
            }
        }
    }
}

/// Parse a `Range: bytes=START-END` header value.
///
/// Returns `Some((start, end))` for a valid absolute or suffix range.
/// Supported forms:
///   - `bytes=START-END` → absolute range
///   - `bytes=START-`    → from START to end of file
///   - `bytes=-N`        → last N bytes (suffix range, per RFC 9110 §14.1.2)
///
/// Returns `None` for malformed values or non-bytes units — callers respond with 416.
fn parse_byte_range(range: &str, total: u64) -> Option<(u64, u64)> {
    let range = range.strip_prefix("bytes=")?;

    // Suffix range: "bytes=-N" → last N bytes of the file.
    if let Some(suffix) = range.strip_prefix('-') {
        let n: u64 = suffix.parse().ok()?;
        if n == 0 || total == 0 {
            return None;
        }
        let start = total.saturating_sub(n);
        return Some((start, total - 1));
    }

    let (start_str, end_str) = range.split_once('-')?;
    let start: u64 = start_str.parse().ok()?;

    // Open-ended range: "bytes=START-" → from start to end of file.
    let end: u64 = if end_str.is_empty() {
        u64::MAX
    } else {
        end_str.parse().ok()?
    };

    if start > end {
        return None;
    }

    Some((start, end))
}

/// HEAD /media/{sha256_ext} — Blossom BUD-01 existence check.
///
/// Content-type is derived from the validated sidecar only — never from raw S3
/// object metadata — to prevent MIME spoofing via tampered storage. If the sidecar
/// is missing, we return 404 rather than fall back to untrusted metadata.
pub async fn head_blob(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(sha256_ext): Path<String>,
    RawQuery(raw_query): RawQuery,
) -> Result<Response, MediaError> {
    validate_media_path(&sha256_ext)?;
    let locator = governed_object_locator(
        raw_query.as_deref(),
        state.providers.media_lifecycle.is_some(),
    )?;
    let media_auth = authenticate_media_read(&state, &headers, &sha256_ext, locator).await?;
    if let Some(lifecycle) = state.providers.media_lifecycle.as_ref() {
        let request = governed_media_read_request(&media_auth)?;
        return match lifecycle.authorize_read(&request).await {
            Ok(MediaAccessDecision::Allowed) => {
                let object = request.object;
                let disposition = if buzz_media::serve_inline(object.media_type.as_str()) {
                    "inline"
                } else {
                    "attachment"
                };
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, object.media_type.as_str())
                    .header(header::CONTENT_LENGTH, object.content_length.to_string())
                    .header(header::CONTENT_DISPOSITION, disposition)
                    .header(header::CACHE_CONTROL, "private, no-store")
                    .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'")
                    .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .header("cross-origin-resource-policy", "same-origin")
                    .header(header::ACCEPT_RANGES, "bytes")
                    .body(axum::body::Body::empty())
                    .map_err(|_| MediaError::Internal)?)
            }
            Ok(MediaAccessDecision::NotFound | MediaAccessDecision::Rejected) => {
                Err(MediaError::NotFound)
            }
            Err(_) => Err(MediaError::ServiceUnavailable),
        };
    }
    let tenant = media_auth.tenant;
    let cache_control = blob_cache_control();

    // Sidecar gate FIRST — reject before any blob I/O.
    let content_type = if sha256_ext.ends_with(".thumb.jpg") {
        let parent_hash = sha256_ext.strip_suffix(".thumb.jpg").unwrap_or(&sha256_ext);
        let _ = state
            .media_storage
            .read_sidecar_mime(&tenant, parent_hash)
            .await
            .ok_or(MediaError::NotFound)?;
        "image/jpeg".to_string()
    } else {
        let sidecar_mime = state
            .media_storage
            .read_sidecar_mime(&tenant, &sha256_ext)
            .await
            .ok_or(MediaError::NotFound)?;
        if sha256_ext.contains('.') {
            let requested_ext = sha256_ext.rsplit('.').next().unwrap_or("");
            let sidecar = state
                .media_storage
                .get_sidecar(&tenant, sha256_ext.split('.').next().unwrap_or(&sha256_ext))
                .await
                .map_err(|_| MediaError::NotFound)?;
            if requested_ext != sidecar.ext {
                return Err(MediaError::NotFound);
            }
        }
        sidecar_mime
    };

    let key = resolve_s3_key(&state.media_storage, &tenant, &sha256_ext).await?;
    match state.media_storage.head_with_metadata(&key).await? {
        Some(meta) => {
            let size_str = meta.size.to_string();
            Ok((
                StatusCode::OK,
                [
                    ("content-type", content_type.as_str()),
                    ("content-length", size_str.as_str()),
                    ("accept-ranges", "bytes"),
                    ("cache-control", cache_control),
                ],
            )
                .into_response())
        }
        None => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}

/// Resolve the S3 key from a URL path segment.
///
/// - `sha256.ext`       → used as-is (already validated by `validate_media_path`)
/// - `sha256` (no dot)  → read sidecar to get extension, return `sha256.ext`
///
/// Sidecar-derived extensions are validated as safe tokens to prevent
/// object-key confusion if sidecar data is ever tampered with.
async fn resolve_s3_key(
    storage: &buzz_media::MediaStorage,
    tenant: &TenantContext,
    sha256_ext: &str,
) -> Result<String, MediaError> {
    if sha256_ext.contains('.') {
        Ok(sha256_ext.to_string())
    } else {
        let sidecar = storage
            .get_sidecar(tenant, sha256_ext)
            .await
            .map_err(|_| MediaError::NotFound)?;
        // Validate sidecar ext — never trust storage as authoritative for path construction
        if !is_safe_ext(&sidecar.ext) {
            return Err(MediaError::NotFound);
        }
        Ok(format!("{}.{}", sha256_ext, sidecar.ext))
    }
}

/// Extract and verify a kind:24242 Blossom auth event from the `Authorization` header.
///
/// Accepts both base64url (BUD-11 spec) and standard base64 (nostr-tools compat).
fn extract_blossom_auth(headers: &HeaderMap) -> Result<nostr::Event, MediaError> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    let header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(MediaError::MissingAuth)?;

    let token = header
        .strip_prefix("Nostr ")
        .ok_or(MediaError::InvalidAuthScheme)?;

    let json_bytes = URL_SAFE_NO_PAD
        .decode(token)
        .or_else(|_| STANDARD.decode(token))
        .map_err(|_| MediaError::InvalidBase64)?;

    let event: nostr::Event =
        serde_json::from_slice(&json_bytes).map_err(|_| MediaError::InvalidAuthEvent)?;

    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use axum::{
        body::Body,
        http::{header, Request, StatusCode},
    };
    use nostr::{EventBuilder, JsonUtil, Keys, Kind, Tag, Timestamp};
    use tower::ServiceExt;
    use uuid::Uuid;

    const VALID_HASH: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    #[test]
    fn serving_write_error_taxonomy_separates_fence_from_backend_failure() {
        let fenced = anyhow::Error::from(buzz_db::DbError::AccessDenied("fenced".to_string()));
        assert!(matches!(
            serving_write_error(fenced),
            MediaError::CommunityWriteFenced
        ));
        let backend = anyhow::Error::from(buzz_db::DbError::Sqlx(sqlx::Error::PoolTimedOut));
        assert!(matches!(
            serving_write_error(backend),
            MediaError::ServiceUnavailable
        ));
    }

    #[test]
    fn upload_routes_distinguish_standard_and_legacy_modes() {
        assert_eq!(
            upload_route_mode("/upload").expect("standard upload route"),
            UploadRouteMode::Upload
        );
        assert_eq!(
            upload_route_mode("/media/upload").expect("legacy upload route"),
            UploadRouteMode::LegacyMedia
        );
        assert!(matches!(
            upload_route_mode("/media"),
            Err(MediaError::NotFound)
        ));
    }

    #[test]
    fn proprietary_iso_bmff_brand_still_uses_video_pipeline() {
        let bytes = b"\x00\x00\x00\x18ftypPRIV\x00\x00\x00\x00isommp42";
        assert!(infer::get(bytes).is_none());
        assert!(should_stream_as_video(bytes));
    }

    #[test]
    fn governed_locator_requires_one_exact_query_parameter() {
        assert_eq!(
            governed_object_locator(Some("ignored=yes"), false).unwrap(),
            None
        );
        let object = governed_object_locator(Some("object=allocation-1"), true)
            .expect("valid locator query")
            .expect("locator is present");
        assert_eq!(object.as_str(), "allocation-1");
        assert!(matches!(
            governed_object_locator(Some("object=one&object=two"), true),
            Err(MediaError::NotFound)
        ));
        assert!(matches!(
            governed_object_locator(Some("object=one&extra=value"), true),
            Err(MediaError::NotFound)
        ));
    }

    #[test]
    fn governed_path_is_bound_to_hash_and_canonical_extension() {
        let hash = [7; 32];
        let object = GovernedMediaObject {
            version: buzz_provider::CONTRACT_VERSION,
            object_id: MediaObjectId::new("allocation-1").expect("object id"),
            channel_id: Uuid::new_v4(),
            content_sha256: hash,
            content_length: 3,
            media_type: MediaType::new("application/pdf").expect("media type"),
            display_filename: MediaFilename::new("report.pdf").expect("filename"),
            uploaded_at_unix_ms: 1,
        };
        let encoded = hex::encode(hash);
        assert!(governed_media_path_matches(
            &format!("{encoded}.bin"),
            &object
        ));
        assert!(governed_media_path_matches(&encoded, &object));
        assert!(!governed_media_path_matches(
            &format!("{encoded}.pdf"),
            &object
        ));
        assert!(!governed_media_path_matches(
            &format!("{encoded}.thumb.jpg"),
            &object
        ));
    }

    #[tokio::test]
    async fn governed_response_is_integrity_checked_private_and_range_bounded() {
        let bytes: Arc<[u8]> = Arc::from(vec![1_u8, 2, 3]);
        let object = GovernedMediaObject {
            version: buzz_provider::CONTRACT_VERSION,
            object_id: MediaObjectId::new("allocation-1").expect("object id"),
            channel_id: Uuid::new_v4(),
            content_sha256: Sha256::digest(bytes.as_ref()).into(),
            content_length: bytes.len() as u64,
            media_type: MediaType::new("application/pdf").expect("media type"),
            display_filename: MediaFilename::new("report.pdf").expect("filename"),
            uploaded_at_unix_ms: 1,
        };

        let full = governed_media_response(&object, Arc::clone(&bytes), &HeaderMap::new())
            .expect("full governed response");
        assert_eq!(full.status(), StatusCode::OK);
        assert_eq!(full.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(
            full.headers()["cross-origin-resource-policy"],
            "same-origin"
        );

        let mut range_headers = HeaderMap::new();
        range_headers.insert(header::RANGE, "bytes=1-2".parse().expect("range"));
        let range = governed_media_response(&object, bytes, &range_headers)
            .expect("partial governed response");
        assert_eq!(range.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(range.headers()[header::CONTENT_RANGE], "bytes 1-2/3");
        let body = axum::body::to_bytes(range.into_body(), 3)
            .await
            .expect("range body");
        assert_eq!(body.as_ref(), &[2, 3]);
    }

    async fn test_state() -> Arc<AppState> {
        let mut config = crate::config::Config::from_env().expect("default config loads");
        config.require_relay_membership = false;
        config.redis_url = "redis://127.0.0.1:1".to_string();
        config.media_uploads_per_minute = 1;
        config.media_max_concurrent_uploads = 2;
        config.media_max_concurrent_uploads_per_pubkey = 1;

        let pool = sqlx::PgPool::connect_lazy(&config.database_url).expect("lazy pg pool");
        let db = buzz_db::Db::from_pool(pool.clone());
        db.ensure_configured_community("relay.example")
            .await
            .expect("seed relay.example community for host-bound media tests");
        let redis_pool = deadpool_redis::Config::from_url(&config.redis_url)
            .create_pool(Some(deadpool_redis::Runtime::Tokio1))
            .expect("redis pool");
        let pubsub = Arc::new(
            buzz_pubsub::PubSubManager::new(&config.redis_url, redis_pool.clone())
                .await
                .expect("pubsub manager"),
        );
        let audit = buzz_audit::AuditService::new(pool.clone());
        let auth = buzz_auth::AuthService::new(config.auth.clone());
        let search = buzz_search::SearchService::new(pool.clone());
        let workflow_engine = Arc::new(buzz_workflow::WorkflowEngine::new(
            db.clone(),
            buzz_workflow::WorkflowConfig::default(),
        ));
        let media_storage = buzz_media::MediaStorage::new(&config.media).expect("media storage");
        let (state, _audit_shutdown) = AppState::new(
            config,
            db,
            redis_pool,
            audit,
            pubsub,
            auth,
            search,
            workflow_engine,
            nostr::Keys::generate(),
            media_storage,
        );
        Arc::new(state)
    }

    async fn media_get_auth_router() -> axum::Router {
        let state = test_state().await;
        axum::Router::new()
            .route(
                "/media/{sha256_ext}",
                axum::routing::get(get_blob).head(head_blob),
            )
            .with_state(state)
    }

    fn media_get_auth_header(keys: &Keys, tags: Vec<Tag>) -> String {
        let event = EventBuilder::new(Kind::from(24242), "Get media")
            .tags(tags)
            .sign_with_keys(keys)
            .expect("sign get auth");
        format!(
            "Nostr {}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(event.as_json().as_bytes())
        )
    }

    fn media_get_tags_for(host: &str, sha256: Option<&str>) -> Vec<Tag> {
        let now = Timestamp::now().as_secs();
        let expiration = (now + 300).to_string();
        let mut tags = vec![
            Tag::parse(["t", "get"]).expect("t tag"),
            Tag::parse(["expiration", &expiration]).expect("expiration tag"),
            Tag::parse(["server", host]).expect("server tag"),
        ];
        if let Some(sha256) = sha256 {
            tags.push(Tag::parse(["x", sha256]).expect("x tag"));
        }
        tags
    }

    fn media_request(method: &str, auth: Option<String>) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("/media/{VALID_HASH}.jpg"))
            .header(header::HOST, "relay.example");
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        builder.body(Body::empty()).expect("request")
    }

    #[tokio::test]
    async fn media_reads_reject_unauthenticated_get_and_head_before_sidecar_gate() {
        for method in ["GET", "HEAD"] {
            let response = media_get_auth_router()
                .await
                .oneshot(media_request(method, None))
                .await
                .expect("response");

            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method}");
        }
    }

    #[tokio::test]
    async fn media_read_with_valid_server_scoped_token_reaches_sidecar_gate() {
        let keys = Keys::generate();
        let auth = media_get_auth_header(&keys, media_get_tags_for("relay.example", None));
        let response = media_get_auth_router()
            .await
            .oneshot(media_request("GET", Some(auth)))
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn media_read_rejects_upload_verb_wrong_server_and_wrong_x() {
        let keys = Keys::generate();
        let now = Timestamp::now().as_secs();
        let expiration = (now + 300).to_string();
        let cases = [
            vec![
                Tag::parse(["t", "upload"]).expect("t tag"),
                Tag::parse(["expiration", &expiration]).expect("expiration tag"),
                Tag::parse(["server", "relay.example"]).expect("server tag"),
            ],
            vec![
                Tag::parse(["t", "get"]).expect("t tag"),
                Tag::parse(["expiration", &expiration]).expect("expiration tag"),
                Tag::parse(["server", "evil.example"]).expect("server tag"),
            ],
            vec![
                Tag::parse(["t", "get"]).expect("t tag"),
                Tag::parse(["expiration", &expiration]).expect("expiration tag"),
                Tag::parse(["x", &"f".repeat(64)]).expect("x tag"),
            ],
        ];

        for tags in cases {
            let auth = media_get_auth_header(&keys, tags);
            let response = media_get_auth_router()
                .await
                .oneshot(media_request("GET", Some(auth)))
                .await
                .expect("response");

            assert_ne!(response.status(), StatusCode::NOT_FOUND);
            assert!(
                response.status() == StatusCode::UNAUTHORIZED
                    || response.status() == StatusCode::FORBIDDEN,
                "unexpected status {}",
                response.status()
            );
        }
    }

    #[tokio::test]
    async fn media_read_accepts_range_header_only_after_auth() {
        let keys = Keys::generate();
        let auth = media_get_auth_header(&keys, media_get_tags_for("relay.example", None));
        let mut request = media_request("GET", Some(auth));
        request
            .headers_mut()
            .insert(header::RANGE, "bytes=0-0".parse().expect("range header"));

        let response = media_get_auth_router()
            .await
            .oneshot(request)
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn upload_rate_limiter_is_scoped_by_community() {
        let state = test_state().await;
        let pubkey = nostr::Keys::generate().public_key();
        let community_a = buzz_core::CommunityId::from_uuid(Uuid::from_u128(0xAAAA));
        let community_b = buzz_core::CommunityId::from_uuid(Uuid::from_u128(0xBBBB));

        assert!(!upload_rate_limited(&state, community_a, &pubkey));
        assert!(upload_rate_limited(&state, community_a, &pubkey));
        assert!(
            !upload_rate_limited(&state, community_b, &pubkey),
            "A's exhausted upload budget must not rate-limit the same key in B"
        );
    }

    #[tokio::test]
    async fn upload_concurrency_limit_is_scoped_by_community() {
        let state = test_state().await;
        let pubkey = nostr::Keys::generate().public_key();
        let community_a = buzz_core::CommunityId::from_uuid(Uuid::from_u128(0xAAAA));
        let community_b = buzz_core::CommunityId::from_uuid(Uuid::from_u128(0xBBBB));

        let permit_a =
            acquire_upload_permit(&state, community_a, &pubkey).expect("first A upload allowed");
        assert!(matches!(
            acquire_upload_permit(&state, community_a, &pubkey),
            Err(MediaError::UploadConcurrencyLimitReached)
        ));
        let permit_b = acquire_upload_permit(&state, community_b, &pubkey)
            .expect("A's in-flight upload must not block B");

        drop(permit_b);
        drop(permit_a);
    }

    #[test]
    fn test_validate_media_path_bare_hash() {
        assert!(validate_media_path(VALID_HASH).is_ok());
    }

    #[test]
    fn test_validate_media_path_hash_ext() {
        for ext in &["jpg", "png", "gif", "webp", "mp4"] {
            assert!(validate_media_path(&format!("{VALID_HASH}.{ext}")).is_ok());
        }
    }

    #[test]
    fn test_validate_media_path_thumb_jpg_only() {
        assert!(validate_media_path(&format!("{VALID_HASH}.thumb.jpg")).is_ok());
        // Other thumb extensions rejected — thumbnails are always JPEG
        assert!(validate_media_path(&format!("{VALID_HASH}.thumb.png")).is_err());
        assert!(validate_media_path(&format!("{VALID_HASH}.thumb.webp")).is_err());
    }

    #[test]
    fn test_validate_media_path_accepts_generic_exts() {
        // Path validation now accepts any safe ext token — the deny-list for
        // dangerous *content* lives in the upload validator, not here. The
        // sidecar ext comparison is the authoritative check at serve time.
        assert!(validate_media_path(&format!("{VALID_HASH}.pdf")).is_ok());
        assert!(validate_media_path(&format!("{VALID_HASH}.docx")).is_ok());
        assert!(validate_media_path(&format!("{VALID_HASH}.zip")).is_ok());
        assert!(validate_media_path(&format!("{VALID_HASH}.mp3")).is_ok());
        assert!(validate_media_path(&format!("{VALID_HASH}.bin")).is_ok());
    }

    #[test]
    fn test_validate_media_path_rejects_malformed_ext() {
        // Reject ext tokens that aren't safe: uppercase, too long, special chars.
        assert!(validate_media_path(&format!("{VALID_HASH}.PDF")).is_err());
        assert!(validate_media_path(&format!("{VALID_HASH}.toolongext")).is_err());
        // 3-segment paths are only valid as the `.thumb.jpg` variant; a
        // hash.tar.gz form is rejected (compound extensions aren't a thing here —
        // the canonical ext is a single token like `gz`).
        assert!(validate_media_path(&format!("{VALID_HASH}.tar.gz")).is_err());
    }

    #[test]
    fn test_is_safe_ext() {
        assert!(is_safe_ext("jpg"));
        assert!(is_safe_ext("docx"));
        assert!(is_safe_ext("7z"));
        assert!(is_safe_ext("bin"));
        assert!(!is_safe_ext("")); // empty
        assert!(!is_safe_ext("PDF")); // uppercase
        assert!(!is_safe_ext("ta r")); // space
        assert!(!is_safe_ext("toolongext")); // > 8 chars
        assert!(!is_safe_ext("../etc")); // traversal chars
    }

    #[test]
    fn test_validate_media_path_rejects_short_hash() {
        assert!(validate_media_path("abc123.jpg").is_err());
    }

    #[test]
    fn test_validate_media_path_rejects_uppercase_hash() {
        let upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        assert!(validate_media_path(&format!("{upper}.jpg")).is_err());
    }

    #[test]
    fn test_validate_media_path_rejects_traversal() {
        assert!(validate_media_path("../etc/passwd").is_err());
        assert!(validate_media_path(&format!("../{VALID_HASH}.jpg")).is_err());
    }

    #[test]
    fn test_validate_media_path_rejects_too_many_segments() {
        assert!(validate_media_path(&format!("{VALID_HASH}.thumb.jpg.extra")).is_err());
    }

    #[test]
    fn test_validate_media_path_rejects_empty() {
        assert!(validate_media_path("").is_err());
    }

    #[test]
    fn test_validate_media_path_rejects_upload_record_keys() {
        // The `_uploads/` per-event records (and `_meta/` sidecars) must be
        // unreachable through the serve path. Axum's single path segment
        // can't even contain `/`, but assert the validator rejects these
        // shapes outright so the property survives any routing change.
        assert!(validate_media_path("_uploads").is_err());
        assert!(validate_media_path(&format!("_uploads/c/{VALID_HASH}/01J.json")).is_err());
        assert!(validate_media_path("_meta").is_err());
        assert!(validate_media_path(&format!("_meta/c/{VALID_HASH}.json")).is_err());
        // Suffix-style metadata keys are also non-servable (>3 segments / bad ext).
        assert!(validate_media_path(&format!("{VALID_HASH}.png.metadata")).is_err());
    }

    #[test]
    fn media_base_url_for_tenant_uses_tenant_host_and_http_scheme() {
        assert_eq!(
            media_base_url_for_tenant("wss://config.example", "tenant-b.example"),
            "https://tenant-b.example/media"
        );
        assert_eq!(
            media_base_url_for_tenant("ws://config.example", "localhost:3100"),
            "http://localhost:3100/media"
        );
    }

    #[test]
    fn rewrite_descriptor_urls_for_tenant_replaces_global_media_host() {
        let hash = "a".repeat(64);
        let mut descriptor = BlobDescriptor {
            url: format!("https://primary.example/media/{hash}.jpg"),
            sha256: hash.clone(),
            size: 42,
            mime_type: "image/jpeg".to_string(),
            uploaded: 1700000000,
            dim: Some("1x1".to_string()),
            blurhash: None,
            thumb: Some(format!("https://primary.example/media/{hash}.thumb.jpg")),
            duration: None,
        };

        rewrite_descriptor_urls_for_tenant(
            &mut descriptor,
            "wss://primary.example",
            "tenant-b.example",
        );

        assert_eq!(
            descriptor.url,
            format!("https://tenant-b.example/media/{hash}.jpg")
        );
        assert_eq!(
            descriptor.thumb,
            Some(format!("https://tenant-b.example/media/{hash}.thumb.jpg"))
        );
    }

    #[test]
    fn test_parse_byte_range_basic() {
        assert_eq!(parse_byte_range("bytes=0-499", 1000), Some((0, 499)));
        assert_eq!(parse_byte_range("bytes=500-999", 1000), Some((500, 999)));
    }

    #[test]
    fn test_parse_byte_range_open_ended() {
        // "bytes=500-" means from 500 to end of file
        assert_eq!(parse_byte_range("bytes=500-", 1000), Some((500, u64::MAX)));
    }

    #[test]
    fn test_parse_byte_range_suffix() {
        // "bytes=-500" on a 1000-byte file → last 500 bytes
        assert_eq!(parse_byte_range("bytes=-500", 1000), Some((500, 999)));
    }

    #[test]
    fn test_parse_byte_range_suffix_larger_than_file() {
        // Suffix larger than file → clamp to start of file
        assert_eq!(parse_byte_range("bytes=-5000", 1000), Some((0, 999)));
    }

    #[test]
    fn test_parse_byte_range_suffix_zero() {
        // "bytes=-0" is nonsensical → None
        assert_eq!(parse_byte_range("bytes=-0", 1000), None);
    }

    #[test]
    fn test_parse_byte_range_suffix_empty_file() {
        // Suffix on empty file → None
        assert_eq!(parse_byte_range("bytes=-500", 0), None);
    }

    #[test]
    fn test_parse_byte_range_rejects_inverted() {
        // start > end is invalid
        assert_eq!(parse_byte_range("bytes=999-0", 1000), None);
    }

    #[test]
    fn test_parse_byte_range_rejects_non_bytes_unit() {
        assert_eq!(parse_byte_range("items=0-10", 1000), None);
    }

    #[test]
    fn test_parse_byte_range_rejects_malformed() {
        assert_eq!(parse_byte_range("bytes=abc-def", 1000), None);
        assert_eq!(parse_byte_range("garbage", 1000), None);
        assert_eq!(parse_byte_range("bytes=", 1000), None);
    }

    #[test]
    fn test_parse_byte_range_zero_start() {
        assert_eq!(parse_byte_range("bytes=0-0", 1000), Some((0, 0)));
    }
}
