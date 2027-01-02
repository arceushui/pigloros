//! Fail-closed `provider-secrets.toml` configuration loader and hosted
//! authoring disclosure / Air-Gapped refusal policy checks.

use std::{fmt, path::Path};

#[cfg(unix)]
use std::{fs, io::Read as _};

#[cfg(unix)]
use rustix::fs::{fstat, openat, FileType, Mode, OFlags, CWD};
use serde::Deserialize;

use crate::starter_worlds::template::is_hex64;

use super::AuthoringError;

/// Maximum byte size accepted for `provider-secrets.toml` (16 KiB).
pub(crate) const MAX_PROVIDER_SECRETS_BYTES: usize = 16_384;
/// Maximum output tokens allowed in any completion request.
pub(crate) const MAX_OUTPUT_TOKENS: u32 = 32_768;

/// Validated `provider-secrets.toml` configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProviderSecrets {
    pub(crate) active_provider: ActiveProvider,
}

/// Active client-side authoring completion provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ActiveProvider {
    None,
    LocalHttp(LocalHttpConfig),
    HostedHttp(HostedHttpConfig),
}

/// Loopback-only local HTTP completion endpoint configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalHttpConfig {
    pub(crate) base_url: String,
    pub(crate) model_id: String,
    pub(crate) max_output_tokens: u32,
}

/// BYO hosted HTTPS completion endpoint configuration.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HostedHttpConfig {
    pub(crate) vendor_id: String,
    pub(crate) endpoint_origin: String,
    pub(crate) model_id: String,
    api_key: String,
    pub(crate) vendor_terms_digest: String,
    pub(crate) daily_spend_cap_usd_micros: u64,
    pub(crate) input_price_usd_micros_per_million_tokens: u64,
    pub(crate) output_price_usd_micros_per_million_tokens: u64,
    pub(crate) max_output_tokens: u32,
    pub(crate) allow_hosted_authoring_when_gateway_network_denied: bool,
}

impl HostedHttpConfig {
    #[cfg(test)]
    pub(crate) fn api_key(&self) -> &str {
        &self.api_key
    }

    pub(crate) fn disclosure(&self) -> HostedDisclosureAck {
        HostedDisclosureAck {
            vendor_id: self.vendor_id.clone(),
            endpoint_origin: self.endpoint_origin.clone(),
            model_id: self.model_id.clone(),
            vendor_terms_digest: self.vendor_terms_digest.clone(),
        }
    }
}

impl fmt::Debug for HostedHttpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostedHttpConfig")
            .field("vendor_id", &self.vendor_id)
            .field("endpoint_origin", &self.endpoint_origin)
            .field("model_id", &self.model_id)
            .field("api_key", &"[REDACTED]")
            .field("vendor_terms_digest", &self.vendor_terms_digest)
            .field(
                "daily_spend_cap_usd_micros",
                &self.daily_spend_cap_usd_micros,
            )
            .field(
                "input_price_usd_micros_per_million_tokens",
                &self.input_price_usd_micros_per_million_tokens,
            )
            .field(
                "output_price_usd_micros_per_million_tokens",
                &self.output_price_usd_micros_per_million_tokens,
            )
            .field("max_output_tokens", &self.max_output_tokens)
            .field(
                "allow_hosted_authoring_when_gateway_network_denied",
                &self.allow_hosted_authoring_when_gateway_network_denied,
            )
            .finish()
    }
}

/// Exact per-session hosted disclosure acknowledgement tuple.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostedDisclosureAck {
    pub(crate) vendor_id: String,
    pub(crate) endpoint_origin: String,
    pub(crate) model_id: String,
    pub(crate) vendor_terms_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProviderSecrets {
    #[serde(default = "default_none")]
    active_provider: String,
    local_http: Option<RawLocalHttp>,
    hosted_http: Option<RawHostedHttp>,
}

fn default_none() -> String {
    "none".to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocalHttp {
    base_url: String,
    model_id: String,
    max_output_tokens: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHostedHttp {
    vendor_id: String,
    endpoint_origin: String,
    model_id: String,
    api_key: String,
    vendor_terms_digest: String,
    daily_spend_cap_usd_micros: u64,
    input_price_usd_micros_per_million_tokens: u64,
    output_price_usd_micros_per_million_tokens: u64,
    max_output_tokens: u32,
    #[serde(default)]
    allow_hosted_authoring_when_gateway_network_denied: bool,
}

/// Load and validate `provider-secrets.toml` from `path` with strict Unix
/// directory (`0700`), file (`0600`), owner (`st_uid`), `O_NOFOLLOW`, hard-link,
/// and 16 KiB size checks.
///
/// # Errors
/// Returns [`AuthoringError`] on permission, ownership, link, size, TOML, or
/// schema violations.
pub(crate) fn load_provider_secrets(path: &Path) -> Result<ProviderSecrets, AuthoringError> {
    let bytes = read_private_file(path, MAX_PROVIDER_SECRETS_BYTES)?;
    parse_provider_secrets(&bytes)
}

/// Parse and validate raw `provider-secrets.toml` bytes.
///
/// # Errors
/// Returns [`AuthoringError`] with `invalid-provider-config` on any violation.
pub(crate) fn parse_provider_secrets(bytes: &[u8]) -> Result<ProviderSecrets, AuthoringError> {
    if bytes.len() > MAX_PROVIDER_SECRETS_BYTES {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            format!("provider-secrets.toml exceeds maximum {MAX_PROVIDER_SECRETS_BYTES} bytes"),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        AuthoringError::new(
            "invalid-provider-config",
            "provider-secrets.toml must be valid UTF-8",
        )
    })?;
    let raw: RawProviderSecrets = toml::from_str(text).map_err(|error| {
        AuthoringError::new(
            "invalid-provider-config",
            format!("failed to parse provider-secrets.toml: {error}"),
        )
    })?;
    let active_provider = match raw.active_provider.as_str() {
        "none" => ActiveProvider::None,
        "local_http" => {
            let local = raw.local_http.ok_or_else(|| {
                AuthoringError::new(
                    "invalid-provider-config",
                    "active_provider is \"local_http\" but [local_http] table is missing",
                )
            })?;
            ActiveProvider::LocalHttp(validate_local_http(local)?)
        }
        "hosted_http" => {
            let hosted = raw.hosted_http.ok_or_else(|| {
                AuthoringError::new(
                    "invalid-provider-config",
                    "active_provider is \"hosted_http\" but [hosted_http] table is missing",
                )
            })?;
            ActiveProvider::HostedHttp(validate_hosted_http(hosted)?)
        }
        other => {
            return Err(AuthoringError::new(
                "invalid-provider-config",
                format!("unsupported active_provider: {other}"),
            ));
        }
    };
    Ok(ProviderSecrets { active_provider })
}

fn validate_local_http(raw: RawLocalHttp) -> Result<LocalHttpConfig, AuthoringError> {
    if !is_loopback_http_url(&raw.base_url) {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            "local_http.base_url must target loopback http://127.0.0.1, http://localhost, or http://[::1]",
        ));
    }
    if raw.model_id.trim().is_empty() {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            "local_http.model_id must not be empty",
        ));
    }
    if raw.max_output_tokens == 0 || raw.max_output_tokens > MAX_OUTPUT_TOKENS {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            format!("local_http.max_output_tokens must be in 1..={MAX_OUTPUT_TOKENS}"),
        ));
    }
    Ok(LocalHttpConfig {
        base_url: raw.base_url,
        model_id: raw.model_id,
        max_output_tokens: raw.max_output_tokens,
    })
}

fn validate_hosted_http(raw: RawHostedHttp) -> Result<HostedHttpConfig, AuthoringError> {
    if raw.vendor_id.trim().is_empty()
        || raw.model_id.trim().is_empty()
        || raw.api_key.trim().is_empty()
    {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            "hosted_http vendor_id, model_id, and api_key must be non-empty",
        ));
    }
    if !is_https_origin(&raw.endpoint_origin) {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            "hosted_http.endpoint_origin must be an https:// origin without path, query, or userinfo",
        ));
    }
    if !is_hex64(&raw.vendor_terms_digest) {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            "hosted_http.vendor_terms_digest must be a 64-character lowercase hex digest",
        ));
    }
    if raw.daily_spend_cap_usd_micros == 0 {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            "hosted_http.daily_spend_cap_usd_micros must be greater than zero",
        ));
    }
    if raw.max_output_tokens == 0 || raw.max_output_tokens > MAX_OUTPUT_TOKENS {
        return Err(AuthoringError::new(
            "invalid-provider-config",
            format!("hosted_http.max_output_tokens must be in 1..={MAX_OUTPUT_TOKENS}"),
        ));
    }
    Ok(HostedHttpConfig {
        vendor_id: raw.vendor_id,
        endpoint_origin: raw.endpoint_origin,
        model_id: raw.model_id,
        api_key: raw.api_key,
        vendor_terms_digest: raw.vendor_terms_digest,
        daily_spend_cap_usd_micros: raw.daily_spend_cap_usd_micros,
        input_price_usd_micros_per_million_tokens: raw.input_price_usd_micros_per_million_tokens,
        output_price_usd_micros_per_million_tokens: raw.output_price_usd_micros_per_million_tokens,
        max_output_tokens: raw.max_output_tokens,
        allow_hosted_authoring_when_gateway_network_denied: raw
            .allow_hosted_authoring_when_gateway_network_denied,
    })
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    if rest
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '@' | '\\' | '?' | '#'))
    {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    if let Some(after_v6) = authority.strip_prefix("[::1]") {
        return after_v6.is_empty() || after_v6.strip_prefix(':').is_some_and(is_valid_port);
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    matches!(host, "127.0.0.1" | "localhost") && port.is_none_or(is_valid_port)
}

fn is_https_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        && port.is_none_or(is_valid_port)
}

/// Enforce closed Gateway mode, network-policy, and per-session disclosure
/// rules before any outbound `hosted_http` call.
///
/// # Errors
/// Returns `air-gapped-hosted-refused`, `unsupported-gateway-mode`,
/// `gateway-network-denied`, or `disclosure-ack-required`.
pub(crate) fn check_hosted_policy(
    config: &HostedHttpConfig,
    gateway_mode: &str,
    gateway_network: &str,
    ack: Option<&HostedDisclosureAck>,
) -> Result<(), AuthoringError> {
    match gateway_mode {
        "air-gapped" => {
            return Err(AuthoringError::new(
                "air-gapped-hosted-refused",
                "hosted_http authoring is unconditionally refused in Air-Gapped mode",
            ));
        }
        "local" | "local-quickstart" => {}
        other => {
            return Err(AuthoringError::new(
                "unsupported-gateway-mode",
                format!("hosted_http authoring is not permitted for Gateway mode {other:?}"),
            ));
        }
    }
    match gateway_network {
        "denied" => {
            if gateway_mode != "local-quickstart"
                && !config.allow_hosted_authoring_when_gateway_network_denied
            {
                return Err(AuthoringError::new(
                    "gateway-network-denied",
                    "hosted_http requires allow_hosted_authoring_when_gateway_network_denied = true when Gateway network is denied",
                ));
            }
        }
        "capability-granted" => {}
        other => {
            return Err(AuthoringError::new(
                "gateway-network-denied",
                format!("hosted_http authoring is refused for Gateway network posture {other:?}"),
            ));
        }
    }
    let expected = config.disclosure();
    if ack != Some(&expected) {
        return Err(AuthoringError::new(
            "disclosure-ack-required",
            "hosted_disclosure_ack must exactly match the configured vendor_id, endpoint_origin, model_id, and vendor_terms_digest",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn config_io_err(error: impl fmt::Display) -> AuthoringError {
    AuthoringError::new(
        "invalid-provider-config",
        format!("failed to read private config: {error}"),
    )
}

fn read_private_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, AuthoringError> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .ok_or_else(|| config_io_err("path must include a parent directory"))?;
        let file_name = path
            .file_name()
            .ok_or_else(|| config_io_err("path must include a file name"))?;
        let uid = rustix::process::getuid().as_raw();
        let dir_flags = OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let dir_fd = openat(CWD, parent, dir_flags, Mode::empty()).map_err(config_io_err)?;
        let dir_stat = fstat(&dir_fd).map_err(config_io_err)?;
        if dir_stat.st_uid != uid || (dir_stat.st_mode & 0o777) != 0o700 {
            return Err(config_io_err(
                "config directory must be owned by current user with mode 0700",
            ));
        }
        let file_flags = OFlags::RDONLY
            .union(OFlags::NOFOLLOW)
            .union(OFlags::NONBLOCK)
            .union(OFlags::CLOEXEC);
        let file_fd =
            openat(&dir_fd, file_name, file_flags, Mode::empty()).map_err(config_io_err)?;
        let file_stat = fstat(&file_fd).map_err(config_io_err)?;
        if FileType::from_raw_mode(file_stat.st_mode) != FileType::RegularFile
            || file_stat.st_nlink > 1
            || file_stat.st_uid != uid
            || (file_stat.st_mode & 0o777) != 0o600
        {
            return Err(config_io_err(
                "provider-secrets.toml must be a single-link regular file owned by current user with mode 0600",
            ));
        }
        let file = fs::File::from(file_fd);
        let mut bytes = Vec::new();
        let limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(config_io_err)?;
        if bytes.len() > max_bytes {
            return Err(config_io_err(format!(
                "provider-secrets.toml exceeds maximum {max_bytes} bytes"
            )));
        }
        Ok(bytes)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, max_bytes);
        Err(AuthoringError::new(
            "invalid-provider-config",
            "private file ownership and mode checks require Unix",
        ))
    }
}
