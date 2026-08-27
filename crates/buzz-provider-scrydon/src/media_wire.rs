//! Exact Scrydon governed-media wire representations.

use serde::{Deserialize, Serialize};

use crate::wire::{ClassificationContext, Failure, TenantScope};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MediaAllocateInput {
    pub display_filename: String,
    pub media_type: String,
    pub content_length: u64,
    pub content_sha256: String,
    pub classification: ClassificationContext,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum MediaAllocateResult {
    Allocated {
        allocation_id: String,
        upload_stream_id: String,
        expires_at_unix_ms: i64,
    },
    Rejected {
        failure: Failure,
    },
    Unavailable {
        failure: Failure,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MediaScanInput {
    pub allocation_id: String,
    pub stored_object_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum MediaScanResult {
    Pending {
        retry_after_milliseconds: u64,
    },
    Clean {
        scan_evidence_id: String,
        content_decision_id: String,
    },
    Blocked {
        scan_evidence_id: String,
        reason_code: String,
        public_message: String,
    },
    Failed {
        failure: Failure,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MediaReleaseInput {
    pub allocation_id: String,
    pub scan_evidence_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum MediaReleaseResult {
    Released {
        media_href: String,
        read_stream_id: String,
        read_stream_expires_at_unix_ms: i64,
        content_sha256: String,
        classification: ClassificationContext,
    },
    Rejected {
        failure: Failure,
    },
    Unavailable {
        failure: Failure,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct MediaStreamScope {
    pub tenant: TenantScope,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum MediaUploadStreamResult {
    Uploaded {
        stored_object_sha256: String,
    },
    Rejected {
        code: String,
        public_message: String,
        retryable: bool,
    },
    Unavailable {
        code: String,
        public_message: String,
        retryable: bool,
    },
}

pub(crate) struct MediaReadStreamRequest<'a> {
    pub allocation_id: &'a str,
    pub read_stream_id: &'a str,
    pub read_stream_expires_at_unix_ms: i64,
    pub principal_record_id: &'a str,
    pub request_id: &'a str,
    pub expected_content_sha256: &'a str,
}

pub(crate) enum MediaReadStreamResult {
    Ready {
        bytes: Vec<u8>,
        content_sha256: String,
        media_type: String,
    },
    Rejected,
    Unavailable,
}
