//! Bounded HTTP transport through the relay's local Dapr sidecar.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use buzz_provider::{ProviderError, ProviderResult};
use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::config::ScrydonProviderConfig;
use crate::media_wire::{
    MediaReadStreamRequest, MediaReadStreamResult, MediaStreamScope, MediaUploadStreamResult,
};
use crate::wire::{RequestEnvelope, ResponseContext, ResponseEnvelope, PROTOCOL, VERSION};

const DEFAULT_REQUEST_BYTES: usize = 512 * 1024;
const DEFAULT_RESPONSE_BYTES: usize = 1024 * 1024;
const CONTENT_REQUEST_BYTES: usize = 12 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct OperationDescriptor {
    pub operation: &'static str,
    pub timeout: Duration,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
}

impl OperationDescriptor {
    pub const RELAY_ASSERTION: Self = Self::new("relay_assertion.consume", 5);
    pub const AUTHORIZATION: Self = Self::new("authorization.decide", 5);
    pub const REVOCATION_CHECK: Self = Self::new("revocation.check", 5);
    pub const REVOCATION_STREAM: Self = Self::new("revocation.stream", 35);
    pub const OUTCOME_APPEND: Self = Self::new("outcome.append", 5);
    pub const AGENT_DISPATCH: Self = Self::new("agent.dispatch", 10);
    pub const MEDIA_ALLOCATE: Self = Self::new("media.allocate", 15);
    pub const MEDIA_SCAN: Self = Self::new("media.scan", 70);
    pub const MEDIA_RELEASE: Self = Self::new("media.release", 15);
    pub const CONTENT_ADMISSION: Self = Self {
        operation: "content.admit",
        timeout: Duration::from_secs(15),
        max_request_bytes: CONTENT_REQUEST_BYTES,
        max_response_bytes: DEFAULT_RESPONSE_BYTES,
    };

    const fn new(operation: &'static str, timeout_seconds: u64) -> Self {
        Self {
            operation,
            timeout: Duration::from_secs(timeout_seconds),
            max_request_bytes: DEFAULT_REQUEST_BYTES,
            max_response_bytes: DEFAULT_RESPONSE_BYTES,
        }
    }
}

#[derive(Debug, Default)]
struct CircuitState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

#[derive(Debug)]
struct CircuitBreaker {
    state: Mutex<CircuitState>,
    failure_threshold: u32,
    cooldown: Duration,
}

impl CircuitBreaker {
    fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            state: Mutex::new(CircuitState::default()),
            failure_threshold,
            cooldown,
        }
    }

    fn admit(&self) -> ProviderResult<()> {
        let mut state = self.state.lock().map_err(|_| ProviderError::Internal)?;
        let Some(open_until) = state.open_until else {
            return Ok(());
        };
        if Instant::now() < open_until {
            return Err(ProviderError::Unavailable);
        }
        state.open_until = None;
        state.consecutive_failures = 0;
        Ok(())
    }

    fn succeeded(&self) -> ProviderResult<()> {
        let mut state = self.state.lock().map_err(|_| ProviderError::Internal)?;
        state.consecutive_failures = 0;
        state.open_until = None;
        Ok(())
    }

    fn failed(&self) -> ProviderResult<()> {
        let mut state = self.state.lock().map_err(|_| ProviderError::Internal)?;
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        if state.consecutive_failures >= self.failure_threshold {
            state.open_until = Some(Instant::now() + self.cooldown);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct ExpectedResponseContext {
    operation: &'static str,
    request_id: String,
    correlation_id: String,
    trace_id: String,
}

/// Shared, bounded Dapr service-invocation client.
#[derive(Clone)]
pub(crate) struct ScrydonClient {
    config: Arc<ScrydonProviderConfig>,
    http: reqwest::Client,
    circuit: Arc<CircuitBreaker>,
}

impl ScrydonClient {
    pub fn new(config: Arc<ScrydonProviderConfig>) -> ProviderResult<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(config.connect_timeout)
            .build()
            .map_err(|_| ProviderError::Internal)?;
        Ok(Self {
            circuit: Arc::new(CircuitBreaker::new(
                config.circuit_failure_threshold,
                config.circuit_cooldown,
            )),
            config,
            http,
        })
    }

    pub async fn invoke<I, O>(
        &self,
        descriptor: OperationDescriptor,
        request: RequestEnvelope<I>,
        relay_assertion: Option<&str>,
    ) -> ProviderResult<O>
    where
        I: Serialize,
        O: DeserializeOwned,
    {
        self.circuit.admit()?;
        let expected = ExpectedResponseContext {
            operation: descriptor.operation,
            request_id: request.context.request_id.clone(),
            correlation_id: request.context.correlation_id.clone(),
            trace_id: request.context.trace_id.clone(),
        };
        if request.context.operation != descriptor.operation {
            return Err(ProviderError::Internal);
        }
        let body = serde_json::to_vec(&request).map_err(|_| ProviderError::Internal)?;
        if body.len() > descriptor.max_request_bytes {
            return Err(ProviderError::InvalidResponse);
        }

        let endpoint = format!(
            "{}/v1.0/invoke/{}.{}/method/api/collaboration/v1/operations/{}",
            self.config.dapr_base_url,
            self.config.target_app_id,
            self.config.target_namespace,
            descriptor.operation
        );
        let mut request_builder = self
            .http
            .post(endpoint)
            .timeout(descriptor.timeout)
            .header("content-type", "application/json")
            .header("dapr-api-token", self.config.dapr_api_token.expose())
            .body(body);
        if let Some(assertion) = relay_assertion {
            request_builder = request_builder.header("x-scrydon-relay-token", assertion);
        }

        let response = match request_builder.send().await {
            Ok(response) => response,
            Err(error) => return self.transport_failure(error),
        };
        if !response.status().is_success() {
            self.circuit.failed()?;
            return Err(ProviderError::Unavailable);
        }
        if response
            .content_length()
            .is_some_and(|length| length > descriptor.max_response_bytes as u64)
        {
            self.circuit.failed()?;
            return Err(ProviderError::InvalidResponse);
        }

        let mut bytes = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => return self.transport_failure(error),
            };
            if bytes.len().saturating_add(chunk.len()) > descriptor.max_response_bytes {
                self.circuit.failed()?;
                return Err(ProviderError::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        let response = serde_json::from_slice::<ResponseEnvelope<O>>(&bytes).map_err(|_| {
            let _ = self.circuit.failed();
            ProviderError::InvalidResponse
        })?;
        if !valid_response_context(&expected, &response.context) {
            self.circuit.failed()?;
            return Err(ProviderError::InvalidResponse);
        }
        self.circuit.succeeded()?;
        Ok(response.result)
    }

    pub async fn upload_media(
        &self,
        scope: &MediaStreamScope,
        allocation_id: &str,
        upload_stream_id: &str,
        media_type: &str,
        content_sha256: &str,
        bytes: Arc<[u8]>,
    ) -> ProviderResult<MediaUploadStreamResult> {
        self.circuit.admit()?;
        let endpoint = self.media_endpoint("upload", allocation_id);
        let request = self
            .media_request(endpoint, &scope.tenant)
            .timeout(Duration::from_secs(75))
            .header("content-type", media_type)
            .header("x-scrydon-media-stream-token", upload_stream_id)
            .header("x-scrydon-media-content-sha256", content_sha256)
            .body(reqwest::Body::from(bytes.to_vec()));
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => return self.transport_failure(error),
        };
        let status = response.status();
        let body = self.read_bounded(response, 64 * 1024).await?;
        let result = serde_json::from_slice::<MediaUploadStreamResult>(&body).map_err(|_| {
            let _ = self.circuit.failed();
            ProviderError::InvalidResponse
        })?;
        let status_matches_result = matches!(
            (&result, status),
            (
                MediaUploadStreamResult::Uploaded { .. },
                reqwest::StatusCode::OK
            ) | (
                MediaUploadStreamResult::Rejected { .. },
                reqwest::StatusCode::FORBIDDEN
            ) | (
                MediaUploadStreamResult::Unavailable { .. },
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            )
        );
        if !status_matches_result {
            self.circuit.failed()?;
            return Err(ProviderError::InvalidResponse);
        }
        if status.is_server_error() {
            self.circuit.failed()?;
        } else {
            self.circuit.succeeded()?;
        }
        Ok(result)
    }

    pub async fn read_media(
        &self,
        scope: &MediaStreamScope,
        request: &MediaReadStreamRequest<'_>,
        max_response_bytes: usize,
    ) -> ProviderResult<MediaReadStreamResult> {
        self.circuit.admit()?;
        let endpoint = self.media_endpoint("read", request.allocation_id);
        let response = match self
            .media_request(endpoint, &scope.tenant)
            .timeout(Duration::from_secs(75))
            .header("x-scrydon-media-stream-token", request.read_stream_id)
            .header(
                "x-scrydon-media-stream-expires-at",
                request.read_stream_expires_at_unix_ms,
            )
            .header(
                "x-scrydon-media-principal-record-id",
                request.principal_record_id,
            )
            .header("x-scrydon-media-request-id", request.request_id)
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => return self.transport_failure(error),
        };
        match response.status() {
            status if status.is_success() => {
                let content_sha256 = response
                    .headers()
                    .get("x-scrydon-media-content-sha256")
                    .and_then(|value| value.to_str().ok())
                    .filter(|value| *value == request.expected_content_sha256)
                    .ok_or(ProviderError::InvalidResponse)?
                    .to_owned();
                let media_type = response
                    .headers()
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.split(';').next())
                    .map(str::trim)
                    .filter(|value| !value.is_empty() && value.len() <= 255)
                    .ok_or(ProviderError::InvalidResponse)?
                    .to_owned();
                let bytes = self.read_bounded(response, max_response_bytes).await?;
                self.circuit.succeeded()?;
                Ok(MediaReadStreamResult::Ready {
                    bytes,
                    content_sha256,
                    media_type,
                })
            }
            status
                if status == reqwest::StatusCode::NOT_FOUND
                    || status == reqwest::StatusCode::FORBIDDEN =>
            {
                let _ = self.read_bounded(response, 64 * 1024).await;
                self.circuit.succeeded()?;
                Ok(MediaReadStreamResult::Rejected)
            }
            status if status.is_server_error() => {
                let _ = self.read_bounded(response, 64 * 1024).await;
                self.circuit.failed()?;
                Ok(MediaReadStreamResult::Unavailable)
            }
            _ => {
                self.circuit.failed()?;
                Err(ProviderError::InvalidResponse)
            }
        }
    }

    fn media_endpoint(&self, action: &str, allocation_id: &str) -> String {
        format!(
            "{}/v1.0/invoke/{}.{}/method/api/collaboration/v1/media/{action}/{allocation_id}",
            self.config.dapr_base_url, self.config.target_app_id, self.config.target_namespace,
        )
    }

    fn media_request(
        &self,
        endpoint: String,
        tenant: &crate::wire::TenantScope,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .http
            .post(endpoint)
            .header("dapr-api-token", self.config.dapr_api_token.expose())
            .header("x-scrydon-media-organization-id", &tenant.organization_id)
            .header("x-scrydon-media-community-id", &tenant.community_id)
            .header("x-scrydon-media-tenant-host", &tenant.tenant_host);
        if let Some(workspace_id) = tenant.workspace_id.as_deref() {
            request = request.header("x-scrydon-media-workspace-id", workspace_id);
        }
        if let Some(environment_id) = tenant.workspace_environment_id.as_deref() {
            request = request.header("x-scrydon-media-workspace-environment-id", environment_id);
        }
        request
    }

    async fn read_bounded(
        &self,
        response: reqwest::Response,
        max_bytes: usize,
    ) -> ProviderResult<Vec<u8>> {
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            self.circuit.failed()?;
            return Err(ProviderError::InvalidResponse);
        }
        let mut bytes = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => return self.transport_failure(error),
            };
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                self.circuit.failed()?;
                return Err(ProviderError::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    fn transport_failure<T>(&self, error: reqwest::Error) -> ProviderResult<T> {
        self.circuit.failed()?;
        if error.is_timeout() {
            Err(ProviderError::Timeout)
        } else {
            Err(ProviderError::Unavailable)
        }
    }
}

fn valid_response_context(expected: &ExpectedResponseContext, actual: &ResponseContext) -> bool {
    actual.version == VERSION
        && actual.protocol == PROTOCOL
        && actual.operation == expected.operation
        && actual.request_id == expected.request_id
        && actual.correlation_id == expected.correlation_id
        && actual.trace_id == expected.trace_id
        && actual.completed_at_unix_ms >= 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn circuit_opens_at_threshold_and_recovers_after_cooldown() {
        let circuit = CircuitBreaker::new(2, Duration::ZERO);
        assert!(circuit.admit().is_ok());
        assert!(circuit.failed().is_ok());
        assert!(circuit.admit().is_ok());
        assert!(circuit.failed().is_ok());
        assert!(circuit.admit().is_ok());
    }

    #[test]
    fn response_context_requires_exact_request_binding() {
        let expected = ExpectedResponseContext {
            operation: "authorization.decide",
            request_id: Uuid::new_v4().to_string(),
            correlation_id: Uuid::new_v4().to_string(),
            trace_id: "a".repeat(32),
        };
        let context = ResponseContext {
            version: VERSION,
            protocol: PROTOCOL.to_string(),
            operation: expected.operation.to_string(),
            request_id: expected.request_id.clone(),
            correlation_id: expected.correlation_id.clone(),
            trace_id: expected.trace_id.clone(),
            completed_at_unix_ms: 1,
        };
        assert!(valid_response_context(&expected, &context));
        let mismatched = ResponseContext {
            request_id: Uuid::new_v4().to_string(),
            ..context
        };
        assert!(!valid_response_context(&expected, &mismatched));
    }
}
