//! Strict startup configuration for the opt-in Scrydon provider profile.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

const PROFILE_ENV: &str = "BUZZ_PROVIDER_PROFILE";
const TENANTS_ENV: &str = "SCRYDON_BUZZ_TENANTS_JSON";
const DAPR_TOKEN_ENV: &str = "DAPR_API_TOKEN";
const APP_TOKEN_ENV: &str = "APP_API_TOKEN";
const DAPR_PORT_ENV: &str = "DAPR_HTTP_PORT";
const NAMESPACE_ENV: &str = "BUZZ_DAPR_NAMESPACE";
const TRUST_DOMAIN_ENV: &str = "DAPR_TRUST_DOMAIN";
const TARGET_APP_ENV: &str = "SCRYDON_API_PLATFORM_DAPR_APP_ID";
const TARGET_NAMESPACE_ENV: &str = "SCRYDON_API_PLATFORM_DAPR_NAMESPACE";

/// Configuration failure that prevents the Scrydon profile from serving safely.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScrydonConfigError {
    /// The selected profile is unknown.
    #[error("unsupported {PROFILE_ENV} value {0:?}")]
    UnsupportedProfile(String),
    /// A required variable was absent or empty.
    #[error("required environment variable {0} is missing or empty")]
    Missing(&'static str),
    /// A configured value is malformed.
    #[error("invalid {name}: {reason}")]
    Invalid {
        /// Environment variable name.
        name: &'static str,
        /// Non-sensitive validation reason.
        reason: String,
    },
}

/// Scrydon authority mapping for one host-bound Buzz community.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrydonTenantMapping {
    /// Authoritative Scrydon organization identifier.
    pub organization_id: Uuid,
    /// Buzz community identifier resolved from the request host.
    pub community_id: Uuid,
    /// Canonical lower-case request authority.
    pub tenant_host: String,
    /// Optional workspace boundary.
    pub workspace_id: Option<Uuid>,
    /// Optional workspace-environment boundary.
    pub workspace_environment_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TenantMappingInput {
    organization_id: Uuid,
    community_id: Uuid,
    tenant_host: String,
    workspace_id: Option<Uuid>,
    workspace_environment_id: Option<Uuid>,
}

/// Redacted Dapr API token used only when calling the local sidecar.
#[derive(Clone)]
pub struct DaprApiToken(Zeroizing<String>);

impl DaprApiToken {
    pub(crate) fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for DaprApiToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DaprApiToken([REDACTED])")
    }
}

/// Validated configuration for the isolated Scrydon provider adapter.
#[derive(Clone)]
pub struct ScrydonProviderConfig {
    pub(crate) dapr_base_url: String,
    pub(crate) dapr_api_token: DaprApiToken,
    pub(crate) app_api_token: DaprApiToken,
    pub(crate) target_app_id: String,
    pub(crate) target_namespace: String,
    pub(crate) workload_namespace: String,
    pub(crate) workload_spiffe_id: String,
    pub(crate) target_spiffe_id: String,
    pub(crate) tenants: HashMap<Uuid, ScrydonTenantMapping>,
    pub(crate) connect_timeout: Duration,
    pub(crate) circuit_failure_threshold: u32,
    pub(crate) circuit_cooldown: Duration,
}

impl fmt::Debug for ScrydonProviderConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScrydonProviderConfig")
            .field("dapr_base_url", &self.dapr_base_url)
            .field("dapr_api_token", &self.dapr_api_token)
            .field("app_api_token", &self.app_api_token)
            .field("target_app_id", &self.target_app_id)
            .field("target_namespace", &self.target_namespace)
            .field("workload_namespace", &self.workload_namespace)
            .field("workload_spiffe_id", &self.workload_spiffe_id)
            .field("target_spiffe_id", &self.target_spiffe_id)
            .field("tenant_count", &self.tenants.len())
            .field("connect_timeout", &self.connect_timeout)
            .field("circuit_failure_threshold", &self.circuit_failure_threshold)
            .field("circuit_cooldown", &self.circuit_cooldown)
            .finish()
    }
}

impl ScrydonProviderConfig {
    /// Loads the optional provider profile from process environment.
    ///
    /// An absent or `stock` profile returns `None` and preserves upstream Buzz
    /// behavior. Selecting `scrydon` makes every required identity and tenant
    /// mapping a hard startup requirement.
    pub fn from_env() -> Result<Option<Self>, ScrydonConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, ScrydonConfigError> {
        let profile = lookup(PROFILE_ENV)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if profile.is_empty() || profile == "stock" {
            return Ok(None);
        }
        if profile != "scrydon" {
            return Err(ScrydonConfigError::UnsupportedProfile(profile));
        }

        let dapr_port = required(DAPR_PORT_ENV, &lookup)?
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(|| ScrydonConfigError::Invalid {
                name: DAPR_PORT_ENV,
                reason: "must be a positive TCP port".to_string(),
            })?;
        let workload_namespace = validated_name(NAMESPACE_ENV, required(NAMESPACE_ENV, &lookup)?)?;
        let trust_domain = validated_name(TRUST_DOMAIN_ENV, required(TRUST_DOMAIN_ENV, &lookup)?)?;
        let target_app_id = validated_name(
            TARGET_APP_ENV,
            lookup(TARGET_APP_ENV).unwrap_or_else(|| "api-platform".to_string()),
        )?;
        let target_namespace = validated_name(
            TARGET_NAMESPACE_ENV,
            lookup(TARGET_NAMESPACE_ENV).unwrap_or_else(|| workload_namespace.clone()),
        )?;
        let token = required(DAPR_TOKEN_ENV, &lookup)?;
        let app_token = required(APP_TOKEN_ENV, &lookup)?;
        let tenants = parse_tenants(&required(TENANTS_ENV, &lookup)?)?;
        let workload_spiffe_id =
            format!("spiffe://{trust_domain}/ns/{workload_namespace}/buzz-relay");
        let target_spiffe_id =
            format!("spiffe://{trust_domain}/ns/{target_namespace}/{target_app_id}");

        Ok(Some(Self {
            dapr_base_url: format!("http://127.0.0.1:{dapr_port}"),
            dapr_api_token: DaprApiToken(Zeroizing::new(token)),
            app_api_token: DaprApiToken(Zeroizing::new(app_token)),
            target_app_id,
            target_namespace,
            workload_namespace,
            workload_spiffe_id,
            target_spiffe_id,
            tenants,
            connect_timeout: Duration::from_secs(1),
            circuit_failure_threshold: 5,
            circuit_cooldown: Duration::from_secs(10),
        }))
    }

    /// Resolves a community only when both the UUID and canonical host match.
    pub fn tenant(&self, community_id: Uuid, tenant_host: &str) -> Option<&ScrydonTenantMapping> {
        self.tenants
            .get(&community_id)
            .filter(|mapping| mapping.tenant_host == tenant_host)
    }

    #[cfg(test)]
    pub(crate) fn for_test(dapr_base_url: String, mapping: ScrydonTenantMapping) -> Self {
        Self {
            dapr_base_url,
            dapr_api_token: DaprApiToken(Zeroizing::new("test-dapr-token".to_string())),
            app_api_token: DaprApiToken(Zeroizing::new("test-app-token".to_string())),
            target_app_id: "api-platform".to_string(),
            target_namespace: "scrydon-collaboration".to_string(),
            workload_namespace: "scrydon-collaboration".to_string(),
            workload_spiffe_id: "spiffe://scrydon.test/ns/scrydon-collaboration/buzz-relay"
                .to_string(),
            target_spiffe_id: "spiffe://scrydon.test/ns/scrydon-collaboration/api-platform"
                .to_string(),
            tenants: HashMap::from([(mapping.community_id, mapping)]),
            connect_timeout: Duration::from_secs(1),
            circuit_failure_threshold: 5,
            circuit_cooldown: Duration::from_secs(1),
        }
    }
}

fn required(
    name: &'static str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<String, ScrydonConfigError> {
    lookup(name)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or(ScrydonConfigError::Missing(name))
}

fn validated_name(name: &'static str, value: String) -> Result<String, ScrydonConfigError> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 63
        || !value.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '-' | '.')
        })
    {
        return Err(ScrydonConfigError::Invalid {
            name,
            reason: "must be a lower-case DNS-style name of at most 63 characters".to_string(),
        });
    }
    Ok(value)
}

fn parse_tenants(raw: &str) -> Result<HashMap<Uuid, ScrydonTenantMapping>, ScrydonConfigError> {
    let inputs = serde_json::from_str::<Vec<TenantMappingInput>>(raw).map_err(|error| {
        ScrydonConfigError::Invalid {
            name: TENANTS_ENV,
            reason: error.to_string(),
        }
    })?;
    if inputs.is_empty() {
        return Err(ScrydonConfigError::Invalid {
            name: TENANTS_ENV,
            reason: "must contain at least one tenant mapping".to_string(),
        });
    }

    let mut mappings = HashMap::with_capacity(inputs.len());
    for input in inputs {
        if input.tenant_host.is_empty()
            || input.tenant_host != input.tenant_host.trim()
            || input.tenant_host != input.tenant_host.to_ascii_lowercase()
            || input.tenant_host.len() > 255
        {
            return Err(ScrydonConfigError::Invalid {
                name: TENANTS_ENV,
                reason: "tenantHost must be a canonical lower-case authority".to_string(),
            });
        }
        if input.workspace_environment_id.is_some() && input.workspace_id.is_none() {
            return Err(ScrydonConfigError::Invalid {
                name: TENANTS_ENV,
                reason: "workspaceEnvironmentId requires workspaceId".to_string(),
            });
        }
        let mapping = ScrydonTenantMapping {
            organization_id: input.organization_id,
            community_id: input.community_id,
            tenant_host: input.tenant_host,
            workspace_id: input.workspace_id,
            workspace_environment_id: input.workspace_environment_id,
        };
        if mappings.insert(mapping.community_id, mapping).is_some() {
            return Err(ScrydonConfigError::Invalid {
                name: TENANTS_ENV,
                reason: "communityId mappings must be unique".to_string(),
            });
        }
    }
    Ok(mappings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured(
        entries: &[(&str, String)],
    ) -> Result<Option<ScrydonProviderConfig>, ScrydonConfigError> {
        ScrydonProviderConfig::from_lookup(|name| {
            entries
                .iter()
                .find_map(|(key, value)| (*key == name).then(|| value.clone()))
        })
    }

    fn valid_entries() -> Vec<(&'static str, String)> {
        let community = Uuid::new_v4();
        let organization = Uuid::new_v4();
        vec![
            (PROFILE_ENV, "scrydon".to_string()),
            (DAPR_PORT_ENV, "3500".to_string()),
            (DAPR_TOKEN_ENV, "dapr-secret-token".to_string()),
            (APP_TOKEN_ENV, "app-secret-token".to_string()),
            (NAMESPACE_ENV, "scrydon-collaboration".to_string()),
            (TRUST_DOMAIN_ENV, "scrydon.test".to_string()),
            (
                TENANTS_ENV,
                format!(
                    r#"[{{"organizationId":"{organization}","communityId":"{community}","tenantHost":"tenant.example.test","workspaceId":null,"workspaceEnvironmentId":null}}]"#
                ),
            ),
        ]
    }

    #[test]
    fn stock_is_the_no_configuration_default() {
        assert!(configured(&[]).is_ok_and(|config| config.is_none()));
    }

    #[test]
    fn scrydon_profile_requires_and_validates_every_tenant_mapping() {
        let entries = valid_entries();
        let config = configured(&entries)
            .expect("valid config")
            .expect("scrydon profile");
        let mapping = config.tenants.values().next().expect("tenant mapping");
        assert!(config
            .tenant(mapping.community_id, "tenant.example.test")
            .is_some());
        assert!(config
            .tenant(mapping.community_id, "other.example.test")
            .is_none());
        assert!(!format!("{config:?}").contains("dapr-secret-token"));
        assert!(!format!("{config:?}").contains("app-secret-token"));
    }

    #[test]
    fn malformed_or_duplicate_tenant_mappings_fail_startup() {
        let mut entries = valid_entries();
        let duplicate = entries
            .iter()
            .find(|(name, _)| *name == TENANTS_ENV)
            .map(|(_, value)| value.trim_matches(['[', ']']).to_string())
            .expect("tenant fixture");
        entries.retain(|(name, _)| *name != TENANTS_ENV);
        entries.push((TENANTS_ENV, format!("[{duplicate},{duplicate}]")));
        assert!(matches!(
            configured(&entries),
            Err(ScrydonConfigError::Invalid {
                name: TENANTS_ENV,
                ..
            })
        ));
    }
}
