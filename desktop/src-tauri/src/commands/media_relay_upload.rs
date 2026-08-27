use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use nostr::{EventBuilder, JsonUtil, Keys, Kind, Tag, Timestamp};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::{
    app_state::AppState,
    relay::{parse_json_response, relay_api_base_url_with_override, relay_error_message},
};

use super::{
    media::BlobDescriptor,
    media_upload_progress::{emit_media_upload_phase, send_upload_attempt, UploadAttempt},
};

#[derive(Clone, Copy, Default)]
pub(super) struct MediaGovernanceContext<'a> {
    pub channel_id: Option<&'a str>,
    pub display_filename: Option<&'a str>,
}

fn sign_blossom_upload_auth(
    keys: &Keys,
    sha256: &str,
    expiry_secs: u64,
    base_url: &str,
) -> Result<nostr::Event, String> {
    let now = Timestamp::now().as_secs();
    let mut tags = vec![
        Tag::parse(vec!["t", "upload"]).map_err(|error| error.to_string())?,
        Tag::parse(vec!["x", sha256]).map_err(|error| error.to_string())?,
        Tag::parse(vec!["expiration", &(now + expiry_secs).to_string()])
            .map_err(|error| error.to_string())?,
    ];
    if let Some(domain) = super::media::extract_server_authority(base_url) {
        tags.push(
            Tag::parse(vec!["server".to_string(), domain]).map_err(|error| error.to_string())?,
        );
    }
    EventBuilder::new(Kind::from(24242), "Upload buzz-media")
        .tags(tags)
        .sign_with_keys(keys)
        .map_err(|error| error.to_string())
}

fn should_retry_legacy_upload(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED
    )
}

/// Execute an authenticated upload shared by all media entry points.
// TODO(v2): Stream large video files to the relay instead of buffering in RAM.
// Current approach works for videos up to ~100MB but will OOM on 500MB files.
// Fix: use reqwest's Body::wrap_stream() to stream from the temp file directly.
// The server already supports streaming upload via process_video_upload.
pub(super) async fn do_upload(
    body: Vec<u8>,
    mime: &str,
    state: &AppState,
    governance: MediaGovernanceContext<'_>,
    progress: Option<(tauri::AppHandle, String)>,
    cancellation: Option<&CancellationToken>,
) -> Result<BlobDescriptor, String> {
    let sha256 = hex::encode(Sha256::digest(&body));

    // Video uploads get a 1-hour auth window to survive slow connections;
    // images use 5 minutes. Must match the server-side max_age_secs values.
    let expiry_secs = if mime.starts_with("video/") {
        3600
    } else {
        300
    };
    let base_url = relay_api_base_url_with_override(state);
    let auth_event = {
        let keys = state.signing_keys()?;
        sign_blossom_upload_auth(&keys, &sha256, expiry_secs, &base_url)?
    };
    let auth_header = format!(
        "Nostr {}",
        URL_SAFE_NO_PAD.encode(auth_event.as_json().as_bytes())
    );
    let body = bytes::Bytes::from(body);
    if let Some((app, progress_id)) = progress.as_ref() {
        emit_media_upload_phase(app, Some(progress_id.as_str()), "uploading");
    }
    let attempt = |url, body| UploadAttempt {
        url,
        auth_header: &auth_header,
        mime,
        sha256: &sha256,
        channel_id: governance.channel_id,
        display_filename: governance.display_filename,
        body,
        progress: progress.as_ref(),
        cancellation,
    };
    let mut response =
        send_upload_attempt(state, attempt(format!("{base_url}/upload"), body.clone())).await?;
    if should_retry_legacy_upload(response.status()) {
        response =
            send_upload_attempt(state, attempt(format!("{base_url}/media/upload"), body)).await?;
    }
    if !response.status().is_success() {
        return Err(relay_error_message(response).await);
    }
    parse_json_response::<BlobDescriptor>(response).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_upload_retry_statuses_are_narrow() {
        assert!(should_retry_legacy_upload(reqwest::StatusCode::NOT_FOUND));
        assert!(should_retry_legacy_upload(
            reqwest::StatusCode::METHOD_NOT_ALLOWED
        ));
        assert!(!should_retry_legacy_upload(
            reqwest::StatusCode::UNPROCESSABLE_ENTITY
        ));
        assert!(!should_retry_legacy_upload(
            reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE
        ));
    }
}
