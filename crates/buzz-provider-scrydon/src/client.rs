//! Bounded HTTP transport through the relay's local Dapr sidecar.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use buzz_provider::{ProviderError, ProviderResult};
use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::config::ScrydonProviderConfig;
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
