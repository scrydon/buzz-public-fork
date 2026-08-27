use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use reqwest::{redirect::Policy, Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::app_state::keyring_service;
use crate::secret_store::SecretStore;

const CLIENT_PROTOCOL: &str = "scrydon-collaboration-client/v1";
const NATIVE_SESSION_PROTOCOL: &str = "scrydon-collaboration-native-session/v1";
const NATIVE_SESSION_EXCHANGE_PATH: &str = "/api/auth/collaboration-native-session/exchange";
const MAX_REQUEST_BYTES: usize = 4_750_000;
const MAX_RESPONSE_BYTES: usize = 4_750_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

const ALLOWED_CLIENT_PATHS: [&str; 8] = [
    "/api/collaboration/client/v1/identity",
    "/api/collaboration/client/v1/sign",
    "/api/collaboration/client/v1/auth-event",
    "/api/collaboration/client/v1/rotate",
    "/api/collaboration/client/v1/revoke",
    "/api/collaboration/client/v1/resources/search",
    "/api/collaboration/client/v1/resources/hydrate",
    "/api/collaboration/client/v1/agents/action",
];

#[derive(Debug, Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ScrydonClientDevice {
    community_id: String,
    tenant_host: String,
    device_ref: String,
    device_class: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ScrydonNativeSessionExchangeRequest {
    protocol: String,
    client_protocol: String,
    device: ScrydonClientDevice,
    code: String,
    state: String,
    code_verifier: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScrydonNativeSessionExchangeResponse {
    protocol: String,
    session: StoredScrydonSession,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredScrydonSession {
    token: String,
    expires_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScrydonNativeSessionEstablished {
    established: bool,
    expires_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScrydonClientPostResponse {
    status: u16,
    body: Value,
}

fn is_loopback_host(host: Host<&str>) -> bool {
    match host {
        Host::Domain(value) => value.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(value) => IpAddr::V4(value).is_loopback(),
        Host::Ipv6(value) => IpAddr::V6(value).is_loopback(),
    }
}

fn parse_api_origin(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|_| "Scrydon API URL must be absolute".to_owned())?;
    let secure = url.scheme() == "https";
    let insecure_development = cfg!(debug_assertions)
        && url.scheme() == "http"
        && url.host().is_some_and(is_loopback_host);
    if !secure && !insecure_development
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Scrydon API URL must be a credential-free HTTPS origin".to_owned());
    }
    Ok(url)
}

fn is_base64url_32(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn is_pkce_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

fn validate_device(device: &ScrydonClientDevice) -> Result<(), String> {
    if uuid::Uuid::parse_str(&device.community_id).is_err()
        || device.tenant_host.is_empty()
        || device.tenant_host.len() > 255
        || device.tenant_host != device.tenant_host.to_ascii_lowercase()
        || !device
            .tenant_host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        || device.device_ref.is_empty()
        || device.device_ref.len() > 256
        || !device
            .device_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
        || device.device_class != "desktop"
    {
        return Err("Invalid Scrydon device binding".to_owned());
    }
    Ok(())
}

fn validate_exchange_request(request: &ScrydonNativeSessionExchangeRequest) -> Result<(), String> {
    if request.protocol != NATIVE_SESSION_PROTOCOL
        || request.client_protocol != CLIENT_PROTOCOL
        || !is_base64url_32(&request.code)
        || !is_base64url_32(&request.state)
        || !is_pkce_verifier(&request.code_verifier)
    {
        return Err("Invalid Scrydon native-session exchange".to_owned());
    }
    validate_device(&request.device)
}

fn validate_request_device(body: &Value, expected: &ScrydonClientDevice) -> Result<(), String> {
    let body_device = body
        .get("device")
        .cloned()
        .ok_or_else(|| "Scrydon request is missing its device binding".to_owned())
        .and_then(|value| {
            serde_json::from_value::<ScrydonClientDevice>(value)
                .map_err(|_| "Scrydon request has an invalid device binding".to_owned())
        })?;
    if &body_device != expected {
        return Err("Scrydon request device binding does not match the stored session".to_owned());
    }
    Ok(())
}

fn validate_stored_session(session: &StoredScrydonSession) -> Result<DateTime<Utc>, String> {
    if session.token.len() < 16
        || session.token.len() > 2_048
        || session
            .token
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("Invalid Scrydon session credential".to_owned());
    }
    session
        .expires_at
        .parse::<DateTime<Utc>>()
        .map_err(|_| "Invalid Scrydon session expiry".to_owned())
}

fn session_storage_key(api_origin: &Url, device: &ScrydonClientDevice) -> String {
    let mut digest = Sha256::new();
    digest.update(b"scrydon-buzz-native-session/v1\0");
    digest.update(api_origin.origin().ascii_serialization().as_bytes());
    digest.update(b"\0");
    digest.update(device.community_id.as_bytes());
    digest.update(b"\0");
    digest.update(device.tenant_host.as_bytes());
    digest.update(b"\0");
    digest.update(device.device_ref.as_bytes());
    format!("scrydon-session:{}", hex::encode(digest.finalize()))
}

fn client() -> Result<Client, String> {
    Client::builder()
        .redirect(Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|_| "Scrydon native HTTP client is unavailable".to_owned())
}

async fn read_bounded_json(response: reqwest::Response) -> Result<Value, String> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err("Scrydon response exceeded its limit".to_owned());
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| "Scrydon response could not be read".to_owned())?;
        if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(bytes.len()) {
            return Err("Scrydon response exceeded its limit".to_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| "Scrydon response was not valid JSON".to_owned())
}

fn load_session(store: &SecretStore, key: &str) -> Result<Option<StoredScrydonSession>, String> {
    let Some(serialized) = store
        .load(key)
        .map_err(|_| "The OS keyring is unavailable for Scrydon sign-in".to_owned())?
    else {
        return Ok(None);
    };
    let session = serde_json::from_str::<StoredScrydonSession>(&serialized)
        .map_err(|_| "The stored Scrydon session is invalid".to_owned())?;
    validate_stored_session(&session)?;
    Ok(Some(session))
}

#[tauri::command]
pub(crate) async fn scrydon_exchange_native_session(
    api_base_url: String,
    request: ScrydonNativeSessionExchangeRequest,
) -> Result<ScrydonNativeSessionEstablished, String> {
    validate_exchange_request(&request)?;
    let api_origin = parse_api_origin(&api_base_url)?;
    let request_origin = api_origin.origin().ascii_serialization();
    let mut endpoint = api_origin.clone();
    endpoint.set_path(NATIVE_SESSION_EXCHANGE_PATH);
    let request_bytes = serde_json::to_vec(&request)
        .map_err(|_| "Scrydon native-session exchange could not be encoded".to_owned())?;
    if request_bytes.len() > MAX_REQUEST_BYTES {
        return Err("Scrydon native-session exchange exceeded its limit".to_owned());
    }
    let response = client()?
        .post(endpoint)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .header("origin", request_origin)
        .body(request_bytes)
        .send()
        .await
        .map_err(|_| "Scrydon native-session exchange is unavailable".to_owned())?;
    if !response.status().is_success() {
        return Err(format!(
            "Scrydon native-session exchange was refused ({})",
            response.status().as_u16()
        ));
    }
    let decoded = read_bounded_json(response).await?;
    let exchange = serde_json::from_value::<ScrydonNativeSessionExchangeResponse>(decoded)
        .map_err(|_| "Scrydon native-session response was invalid".to_owned())?;
    if exchange.protocol != NATIVE_SESSION_PROTOCOL
        || validate_stored_session(&exchange.session)? <= Utc::now()
    {
        return Err("Scrydon native-session response was invalid".to_owned());
    }

    let key = session_storage_key(&api_origin, &request.device);
    let serialized = serde_json::to_string(&exchange.session)
        .map_err(|_| "Scrydon session could not be stored".to_owned())?;
    SecretStore::shared(keyring_service())
        .store(&key, &serialized)
        .map_err(|_| "The OS keyring is unavailable for Scrydon sign-in".to_owned())?;

    Ok(ScrydonNativeSessionEstablished {
        established: true,
        expires_at: exchange.session.expires_at,
    })
}

#[tauri::command]
pub(crate) async fn scrydon_client_post(
    api_base_url: String,
    path: String,
    device: ScrydonClientDevice,
    body: Value,
) -> Result<ScrydonClientPostResponse, String> {
    validate_device(&device)?;
    if !ALLOWED_CLIENT_PATHS.contains(&path.as_str()) {
        return Err("Scrydon client path is not allowed".to_owned());
    }
    validate_request_device(&body, &device)?;
    let api_origin = parse_api_origin(&api_base_url)?;
    let key = session_storage_key(&api_origin, &device);
    let store = SecretStore::shared(keyring_service());
    let Some(session) = load_session(store, &key)? else {
        return Ok(ScrydonClientPostResponse {
            status: StatusCode::UNAUTHORIZED.as_u16(),
            body: serde_json::json!({
                "error": {
                    "code": "collaboration.native_session.required",
                    "message": "A live Scrydon session is required.",
                    "retryable": false
                }
            }),
        });
    };
    if validate_stored_session(&session)? <= Utc::now() {
        let _ = store.delete(&key);
        return Ok(ScrydonClientPostResponse {
            status: StatusCode::UNAUTHORIZED.as_u16(),
            body: serde_json::json!({
                "error": {
                    "code": "collaboration.native_session.expired",
                    "message": "The Scrydon session expired.",
                    "retryable": false
                }
            }),
        });
    }

    let request_bytes =
        serde_json::to_vec(&body).map_err(|_| "Scrydon request could not be encoded".to_owned())?;
    if request_bytes.len() > MAX_REQUEST_BYTES {
        return Err("Scrydon request exceeded its limit".to_owned());
    }
    let mut endpoint = api_origin;
    endpoint.set_path(&path);
    let response = client()?
        .post(endpoint)
        .bearer_auth(&session.token)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .body(request_bytes)
        .send()
        .await
        .map_err(|_| "Scrydon collaboration is unavailable".to_owned())?;
    let status = response.status();
    let decoded = read_bounded_json(response).await?;
    if status == StatusCode::UNAUTHORIZED {
        let _ = store.delete(&key);
    }
    Ok(ScrydonClientPostResponse {
        status: status.as_u16(),
        body: decoded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(reference: &str) -> ScrydonClientDevice {
        ScrydonClientDevice {
            community_id: "01981274-2f80-7c9e-889d-e78bb10c8fb5".to_owned(),
            tenant_host: "collaboration.example.test".to_owned(),
            device_ref: reference.to_owned(),
            device_class: "desktop".to_owned(),
        }
    }

    #[test]
    fn api_origins_and_client_paths_are_fail_closed() {
        assert!(parse_api_origin("https://api.example.test").is_ok());
        for raw in [
            "https://user:pass@api.example.test",
            "https://api.example.test/prefix",
            "https://api.example.test?next=elsewhere",
            "ftp://api.example.test",
        ] {
            assert!(parse_api_origin(raw).is_err(), "{raw}");
        }
        assert!(ALLOWED_CLIENT_PATHS.contains(&"/api/collaboration/client/v1/identity"));
        assert!(!ALLOWED_CLIENT_PATHS.contains(&"/api/collaboration/client/v1/identity/../admin"));
    }

    #[test]
    fn session_key_is_opaque_and_device_bound() {
        let origin = Url::parse("https://api.example.test").expect("valid test URL");
        let first = session_storage_key(&origin, &device("desktop:first"));
        let second = session_storage_key(&origin, &device("desktop:second"));
        assert_ne!(first, second);
        assert!(!first.contains("api.example.test"));
        assert!(!first.contains("desktop:first"));
    }

    #[test]
    fn exchange_contract_rejects_unknown_or_weak_fields() {
        let valid = serde_json::json!({
            "protocol": NATIVE_SESSION_PROTOCOL,
            "clientProtocol": CLIENT_PROTOCOL,
            "device": device("desktop:first"),
            "code": "B".repeat(43),
            "state": "A".repeat(43),
            "codeVerifier": "v".repeat(43)
        });
        let parsed = serde_json::from_value::<ScrydonNativeSessionExchangeRequest>(valid)
            .expect("valid exchange request");
        assert!(validate_exchange_request(&parsed).is_ok());
        assert!(
            serde_json::from_value::<ScrydonNativeSessionExchangeRequest>(serde_json::json!({
                "protocol": NATIVE_SESSION_PROTOCOL,
                "clientProtocol": CLIENT_PROTOCOL,
                "device": device("desktop:first"),
                "code": "short",
                "state": "A".repeat(43),
                "codeVerifier": "v".repeat(43),
                "redirect": "https://attacker.test"
            }))
            .is_err()
        );
    }

    #[test]
    fn renderer_requests_cannot_swap_the_keyring_device_binding() {
        let expected = device("desktop:first");
        assert!(
            validate_request_device(&serde_json::json!({ "device": expected }), &expected).is_ok()
        );
        assert!(validate_request_device(
            &serde_json::json!({ "device": device("desktop:second") }),
            &expected
        )
        .is_err());
        assert!(validate_request_device(&serde_json::json!({}), &expected).is_err());
    }
}
