//! Loopback HTTP server for `pos authoring-helper serve`:
//! `POST /authoring/bootstrap`, `GET /authoring/session`, and `POST /authoring/draft`.
//!
//! Enforces zero cookies, `Sec-Fetch-Site: same-origin` when sent by a browser,
//! loopback `Origin` checks, 80 KiB outer request body caps, read-only Gateway
//! policy discovery, Air-Gapped hosted refusal, hosted disclosure confirmation,
//! durable spend-ledger reservation/reconciliation, and closed `DraftBundleV1`
//! schema validation.

use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};

use super::{
    config::{check_hosted_policy, ActiveProvider, HostedDisclosureAck, ProviderSecrets},
    gateway_client::ReadOnlyGatewayClient,
    sanitize::sanitize_user_bytes,
    spend_ledger::SpendLedger,
    transport::{CompletionRequest, CompletionTarget, CompletionTransport},
    validate::parse_and_validate_nl_draft,
    AuthoringError,
};

/// Maximum outer HTTP request body size for `POST /authoring/draft` (80 KiB).
pub(crate) const MAX_DRAFT_HTTP_BODY_BYTES: usize = 81_920;
const MAX_BOOTSTRAP_HTTP_BODY_BYTES: usize = 4_096;
const AUTHORING_PROBLEMS: &str = "urn:pigloros:authoring:v1:problem:";
const SYSTEM_PROMPT: &str = "You are a Scenario Room authoring drafter. Emit a single strict DraftBundleV1 JSON object matching the host's admitted plugins, governance_ref, privacy_export_ref, and participant entity IDs. Never emit prose outside JSON.";

/// Clock source for UTC calendar day (`YYYY-MM-DD`) so tests can deterministically
/// exercise day rollover and clock-regression detection.
pub(crate) trait UtcDayClock: Send + Sync {
    fn today_utc(&self) -> String;
}

/// System wall-clock UTC calendar day (`YYYY-MM-DD`) computed from `SystemTime`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SystemUtcDayClock;

impl UtcDayClock for SystemUtcDayClock {
    fn today_utc(&self) -> String {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        unix_days_to_iso_date(secs / 86_400)
    }
}

/// Civil date from days since `1970-01-01` (Howard Hinnant's Euclidean algorithm).
pub(crate) fn unix_days_to_iso_date(days_since_epoch: u64) -> String {
    let z = i64::try_from(days_since_epoch).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}")
}

/// Generate a 256-bit CSPRNG token encoded as 64 lowercase hexadecimal characters.
///
/// # Errors
/// Returns `rng-unavailable` if OS randomness cannot be read.
pub(crate) fn generate_token_hex64() -> Result<String, AuthoringError> {
    #[cfg(unix)]
    {
        use std::io::Read as _;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut bytes = [0_u8; 32];
        let mut file = std::fs::File::open("/dev/urandom").map_err(|error| {
            AuthoringError::new("rng-unavailable", format!("failed to open CSPRNG: {error}"))
        })?;
        file.read_exact(&mut bytes).map_err(|error| {
            AuthoringError::new("rng-unavailable", format!("failed to read CSPRNG: {error}"))
        })?;
        let mut hex = String::with_capacity(64);
        for byte in bytes {
            hex.push(char::from(HEX[usize::from(byte >> 4)]));
            hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(hex)
    }
    #[cfg(not(unix))]
    {
        Err(AuthoringError::new(
            "rng-unavailable",
            "CSPRNG token generation requires Unix",
        ))
    }
}

/// Write the CLI helper token to `path` with strict `0600` mode inside a `0700` directory.
///
/// # Errors
/// Returns `io-error` if the directory or token file cannot be created privately.
pub(crate) fn write_private_token_file(path: &Path, token: &str) -> Result<(), AuthoringError> {
    #[cfg(unix)]
    {
        use rustix::fs::{fstat, openat, FileType, Mode, OFlags, CWD};
        use std::io::Write as _;

        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .ok_or_else(|| AuthoringError::new("io-error", "token path must include parent dir"))?;
        let file_name = path
            .file_name()
            .ok_or_else(|| AuthoringError::new("io-error", "token path must include file name"))?;
        let uid = rustix::process::getuid().as_raw();
        let dir_flags = OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let dir_fd = openat(CWD, parent, dir_flags, Mode::empty()).map_err(|error| {
            AuthoringError::new("io-error", format!("failed to open token dir: {error}"))
        })?;
        let dir_stat = fstat(&dir_fd).map_err(|error| {
            AuthoringError::new("io-error", format!("failed to stat token dir: {error}"))
        })?;
        if dir_stat.st_uid != uid || (dir_stat.st_mode & 0o777) != 0o700 {
            return Err(AuthoringError::new(
                "io-error",
                "token directory must be owned by current user with mode 0700",
            ));
        }
        let flags = OFlags::WRONLY
            .union(OFlags::CREATE)
            .union(OFlags::TRUNC)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let fd =
            openat(&dir_fd, file_name, flags, Mode::from_raw_mode(0o600)).map_err(|error| {
                AuthoringError::new("io-error", format!("failed to open token file: {error}"))
            })?;
        let stat = fstat(&fd).map_err(|error| {
            AuthoringError::new("io-error", format!("failed to stat token file: {error}"))
        })?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_nlink > 1
            || stat.st_uid != uid
            || (stat.st_mode & 0o777) != 0o600
        {
            return Err(AuthoringError::new(
                "io-error",
                "token file must be a single-link regular file owned by current user with mode 0600",
            ));
        }
        let mut file = std::fs::File::from(fd);
        file.write_all(token.as_bytes()).map_err(|error| {
            AuthoringError::new("io-error", format!("failed to write token file: {error}"))
        })?;
        file.sync_all().map_err(|error| {
            AuthoringError::new("io-error", format!("failed to sync token file: {error}"))
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, token);
        Err(AuthoringError::new(
            "io-error",
            "private token file creation requires Unix",
        ))
    }
}

pub(super) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

struct TokenStore {
    bootstrap_code: Option<String>,
    browser_tokens: BTreeSet<String>,
    helper_token: String,
}

/// Shared state for the loopback authoring helper HTTP server.
pub(crate) struct AuthoringServerState {
    pub(crate) actor_entity_id: String,
    pub(crate) secrets: ProviderSecrets,
    pub(crate) gateway: ReadOnlyGatewayClient,
    pub(crate) ledger: SpendLedger,
    pub(crate) transport: Arc<dyn CompletionTransport>,
    pub(crate) clock: Arc<dyn UtcDayClock>,
    tokens: Mutex<TokenStore>,
}

impl AuthoringServerState {
    pub(crate) const fn new(
        actor_entity_id: String,
        secrets: ProviderSecrets,
        gateway: ReadOnlyGatewayClient,
        ledger: SpendLedger,
        transport: Arc<dyn CompletionTransport>,
        clock: Arc<dyn UtcDayClock>,
        bootstrap_code: String,
        helper_token: String,
    ) -> Self {
        Self {
            actor_entity_id,
            secrets,
            gateway,
            ledger,
            transport,
            clock,
            tokens: Mutex::new(TokenStore {
                bootstrap_code: Some(bootstrap_code),
                browser_tokens: BTreeSet::new(),
                helper_token,
            }),
        }
    }

    fn is_authenticated(&self, headers: &HeaderMap) -> bool {
        let Ok(store) = self.tokens.lock() else {
            return false;
        };
        if let Some(browser) = headers
            .get("x-piglor-browser-token")
            .and_then(|v| v.to_str().ok())
        {
            if store
                .browser_tokens
                .iter()
                .any(|known| constant_time_eq(known.as_bytes(), browser.as_bytes()))
            {
                return true;
            }
        }
        if let Some(helper) = headers
            .get("x-piglor-helper-token")
            .and_then(|v| v.to_str().ok())
        {
            if constant_time_eq(store.helper_token.as_bytes(), helper.as_bytes()) {
                return true;
            }
        }
        false
    }
}

/// Build the `/authoring/*` Axum router with strict same-origin and zero-cookie guard.
pub(crate) fn authoring_router(state: Arc<AuthoringServerState>) -> Router {
    Router::new()
        .route("/authoring/bootstrap", post(handle_bootstrap))
        .route(
            "/authoring/session",
            get(
                |State(state): State<Arc<AuthoringServerState>>, headers: HeaderMap| {
                    std::future::ready(handle_session(&state, &headers))
                },
            ),
        )
        .route("/authoring/draft", post(handle_draft))
        .with_state(state)
        .layer(middleware::from_fn(origin_and_cookie_guard))
}

/// Validate canonical 26-character uppercase Crockford Base32 ULID syntax.
pub(crate) fn is_canonical_ulid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 26
        && matches!(bytes[0], b'0'..=b'7')
        && bytes[1..].iter().all(|b| {
            matches!(
                b,
                b'0'..=b'9' | b'A'..=b'H' | b'J'..=b'K' | b'M'..=b'N' | b'P'..=b'T' | b'V'..=b'Z'
            )
        })
}

pub(super) fn is_loopback_authority(authority: &str) -> bool {
    if authority.contains('/') || authority.contains('@') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|port| port.parse::<u16>().is_ok());
    }
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    matches!(host, "localhost" | "127.0.0.1") && port.is_none_or(|p| p.parse::<u16>().is_ok())
}

fn is_loopback_origin(origin: &str) -> bool {
    origin
        .strip_prefix("http://")
        .is_some_and(is_loopback_authority)
}

async fn origin_and_cookie_guard(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let refused = if headers.contains_key(header::COOKIE) {
        Some("cookie authentication is prohibited on authoring routes")
    } else if headers.get_all(header::HOST).iter().count() != 1
        || headers.get_all(header::ORIGIN).iter().count() > 1
        || headers.get_all("sec-fetch-site").iter().count() > 1
    {
        Some("missing or duplicate Host/Origin/Sec-Fetch-Site header")
    } else if headers
        .get(header::HOST)
        .is_none_or(|v| !is_loopback_authority(v.to_str().unwrap_or_default()))
    {
        Some("Host must be a loopback authority")
    } else if headers
        .get("sec-fetch-site")
        .is_some_and(|v| v.to_str().unwrap_or_default() != "same-origin")
    {
        Some("Sec-Fetch-Site must be same-origin")
    } else if headers
        .get(header::ORIGIN)
        .is_some_and(|v| !is_loopback_origin(v.to_str().unwrap_or_default()))
    {
        Some("Origin must be a loopback origin")
    } else {
        None
    };
    let mut response = match refused {
        Some(detail) => error_response(&AuthoringError::new("origin-refused", detail)),
        None => next.run(request).await,
    };
    let out_headers = response.headers_mut();
    out_headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    out_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapRequest {
    bootstrap_code: String,
}

async fn handle_bootstrap(State(state): State<Arc<AuthoringServerState>>, body: Body) -> Response {
    let Ok(bytes) = to_bytes(body, MAX_BOOTSTRAP_HTTP_BODY_BYTES).await else {
        return error_response(&AuthoringError::new(
            "input-too-large",
            "bootstrap request body exceeded size limit",
        ));
    };
    let parsed_req = serde_json::from_slice::<BootstrapRequest>(&bytes);
    drop(bytes);
    let Ok(req) = parsed_req else {
        return error_response(&AuthoringError::new(
            "invalid-input",
            "bootstrap request must be a closed JSON object with bootstrap_code",
        ));
    };
    let new_token = match generate_token_hex64() {
        Ok(token) => token,
        Err(error) => return error_response(&error),
    };
    let redeemed = {
        let Ok(mut store) = state.tokens.lock() else {
            return error_response(&AuthoringError::new(
                "internal-safe-failure",
                "token store lock poisoned",
            ));
        };
        let matched = store.bootstrap_code.as_ref().is_some_and(|expected| {
            constant_time_eq(expected.as_bytes(), req.bootstrap_code.as_bytes())
        });
        if matched {
            store.bootstrap_code = None;
            store.browser_tokens.insert(new_token.clone());
        }
        matched
    };
    if !redeemed {
        return error_response(&AuthoringError::new(
            "unauthenticated",
            "invalid or already-used bootstrap_code",
        ));
    }
    json_ok(&json!({ "browser_token": new_token }))
}

fn handle_session(state: &AuthoringServerState, headers: &HeaderMap) -> Response {
    if !state.is_authenticated(headers) {
        return error_response(&AuthoringError::new(
            "unauthenticated",
            "valid x-piglor-browser-token or x-piglor-helper-token is required",
        ));
    }
    let body = match &state.secrets.active_provider {
        ActiveProvider::None => json!({
            "actor_entity_id": state.actor_entity_id,
            "active_provider": "none",
        }),
        ActiveProvider::LocalHttp(cfg) => json!({
            "actor_entity_id": state.actor_entity_id,
            "active_provider": "local_http",
            "local_http": {
                "model_id": cfg.model_id,
                "max_output_tokens": cfg.max_output_tokens,
            },
        }),
        ActiveProvider::HostedHttp(cfg) => json!({
            "actor_entity_id": state.actor_entity_id,
            "active_provider": "hosted_http",
            "hosted_disclosure": {
                "vendor_id": cfg.vendor_id,
                "endpoint_origin": cfg.endpoint_origin,
                "model_id": cfg.model_id,
                "vendor_terms_digest": cfg.vendor_terms_digest,
            },
        }),
    };
    json_ok(&body)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftRequest {
    user_text: String,
    actor_entity_id: String,
    #[serde(default)]
    strict_no_urls: bool,
    hosted_disclosure_ack: Option<HostedDisclosureAck>,
}

async fn handle_draft(
    State(state): State<Arc<AuthoringServerState>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !state.is_authenticated(&headers) {
        return error_response(&AuthoringError::new(
            "unauthenticated",
            "valid x-piglor-browser-token or x-piglor-helper-token is required",
        ));
    }
    let Ok(bytes) = to_bytes(body, MAX_DRAFT_HTTP_BODY_BYTES).await else {
        return error_response(&AuthoringError::new(
            "input-too-large",
            format!("request body exceeds maximum {MAX_DRAFT_HTTP_BODY_BYTES} bytes"),
        ));
    };
    let parsed_req = serde_json::from_slice::<DraftRequest>(&bytes);
    drop(bytes);
    let Ok(req) = parsed_req else {
        return error_response(&AuthoringError::new(
            "invalid-input",
            "draft request must be a closed JSON object",
        ));
    };
    match run_draft_pipeline(&state, &req).await {
        Ok(bundle) => json_ok(&bundle),
        Err(error) => error_response(&error),
    }
}

async fn run_hosted_completion(
    state: &AuthoringServerState,
    cfg: &super::config::HostedHttpConfig,
    snapshot: &super::gateway_client::AuthenticatedGatewaySnapshot,
    ack: Option<&HostedDisclosureAck>,
    user_prompt: String,
) -> Result<super::transport::CompletionResponse, AuthoringError> {
    check_hosted_policy(cfg, &snapshot.gateway_mode, &snapshot.gateway_network, ack)?;
    if !state.transport.supports_hosted() {
        return Err(AuthoringError::new(
            "provider-unavailable",
            "hosted HTTPS completion transport is not configured in this build",
        ));
    }
    let comp_req = CompletionRequest {
        system_prompt: SYSTEM_PROMPT.to_owned(),
        user_prompt,
        model_id: cfg.model_id.clone(),
        max_output_tokens: cfg.max_output_tokens,
    };
    let worst_case = SpendLedger::worst_case_cost_usd_micros(
        comp_req.serialized_body().len(),
        cfg.max_output_tokens,
        cfg.input_price_usd_micros_per_million_tokens,
        cfg.output_price_usd_micros_per_million_tokens,
    )?;
    let today = state.clock.today_utc();
    let reservation = state
        .ledger
        .reserve(&today, worst_case, cfg.daily_spend_cap_usd_micros)?;
    // If completion fails or client disconnects, the worst-case reservation stays durable.
    let resp = state
        .transport
        .complete(CompletionTarget::HostedHttp(cfg), &comp_req)
        .await?;
    if let (Some(in_tok), Some(out_tok)) = (resp.input_tokens, resp.output_tokens) {
        let actual = SpendLedger::worst_case_cost_usd_micros(
            usize::try_from(in_tok).unwrap_or(usize::MAX),
            u32::try_from(out_tok).unwrap_or(u32::MAX),
            cfg.input_price_usd_micros_per_million_tokens,
            cfg.output_price_usd_micros_per_million_tokens,
        )?;
        drop(state.ledger.reconcile(&reservation, actual)?);
    }
    Ok(resp)
}

async fn run_draft_pipeline(
    state: &AuthoringServerState,
    req: &DraftRequest,
) -> Result<JsonValue, AuthoringError> {
    if !is_canonical_ulid(&req.actor_entity_id) {
        return Err(AuthoringError::new(
            "invalid-input",
            "actor_entity_id must be a canonical uppercase ULID",
        ));
    }
    let sanitized = sanitize_user_bytes(req.user_text.as_bytes(), req.strict_no_urls)?;
    let snapshot = state.gateway.fetch_snapshot(&req.actor_entity_id).await?;
    if snapshot.governance_record_id.is_none() {
        return Err(AuthoringError::new(
            "missing-governance-record",
            "host AuthoringContext has no governance_record_id",
        ));
    }
    if snapshot.granted_consents.is_empty() {
        return Err(AuthoringError::new(
            "missing-consent",
            "Session has zero active granted consents",
        ));
    }
    let user_prompt = format!(
        "Actor: {}\nAuthoringContext: {}\nUser request:\n{}",
        req.actor_entity_id,
        snapshot.authoring_context_summary(),
        sanitized.text
    );
    let completion = match &state.secrets.active_provider {
        ActiveProvider::None => {
            return Err(AuthoringError::new(
                "provider-unavailable",
                "active_provider is none; natural-language authoring is disabled",
            ));
        }
        ActiveProvider::LocalHttp(cfg) => {
            let comp_req = CompletionRequest {
                system_prompt: SYSTEM_PROMPT.to_owned(),
                user_prompt,
                model_id: cfg.model_id.clone(),
                max_output_tokens: cfg.max_output_tokens,
            };
            state
                .transport
                .complete(CompletionTarget::LocalHttp(cfg), &comp_req)
                .await?
        }
        ActiveProvider::HostedHttp(cfg) => {
            run_hosted_completion(
                state,
                cfg,
                &snapshot,
                req.hosted_disclosure_ack.as_ref(),
                user_prompt,
            )
            .await?
        }
    };
    parse_and_validate_nl_draft(
        &completion.raw_output,
        &snapshot.binding_context,
        &sanitized.warnings,
    )
}

fn json_ok(value: &JsonValue) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        value.to_string(),
    )
        .into_response()
}

pub(super) fn status_for_error(code: &str) -> (StatusCode, bool) {
    match code {
        "unauthenticated" => (StatusCode::UNAUTHORIZED, false),
        "unauthorized"
        | "origin-refused"
        | "air-gapped-hosted-refused"
        | "disclosure-ack-required"
        | "gateway-network-denied"
        | "unsupported-gateway-mode" => (StatusCode::FORBIDDEN, false),
        "daily-spend-cap-exceeded" => (StatusCode::TOO_MANY_REQUESTS, false),
        "provider-timeout" => (StatusCode::GATEWAY_TIMEOUT, true),
        "provider-unavailable" | "gateway-unavailable" => (StatusCode::SERVICE_UNAVAILABLE, true),
        "ledger-corrupt"
        | "ledger-clock-regression"
        | "rng-unavailable"
        | "internal-safe-failure" => (StatusCode::INTERNAL_SERVER_ERROR, false),
        _ => (StatusCode::BAD_REQUEST, false),
    }
}

fn error_response(error: &AuthoringError) -> Response {
    let code = error.code;
    let (status, retryable) = status_for_error(code);
    let body = json!({
        "type": format!("{AUTHORING_PROBLEMS}{code}"),
        "status": status.as_u16(),
        "detail": &error.detail,
        "code": code,
        "retryable": retryable,
    });
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        body.to_string(),
    )
        .into_response()
}
