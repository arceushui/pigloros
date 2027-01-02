//! CLI subcommands for `pos authoring-helper`.

use std::{
    error::Error,
    fs::File,
    io::Read as _,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use serde_json::json;

use crate::starter_worlds::bind::GatewayBindingContext;

use super::{
    config::{check_hosted_policy, load_provider_secrets, ActiveProvider, HostedDisclosureAck},
    gateway_client::ReadOnlyGatewayClient,
    sanitize::{sanitize_user_bytes, MAX_USER_TEXT_BYTES},
    server::{
        authoring_router, generate_token_hex64, write_private_token_file, AuthoringServerState,
        SystemUtcDayClock,
    },
    spend_ledger::SpendLedger,
    transport::LoopbackCompletionTransport,
    validate::{parse_and_validate_nl_draft, MAX_MODEL_OUTPUT_BYTES},
    AuthoringError,
};

const MAX_CONTEXT_FILE_BYTES: usize = 1_048_576;

const USAGE: &str = "\
Usage:
  pos authoring-helper sanitize <file> [--strict-no-urls]
  pos authoring-helper check-config <provider-secrets.toml> [--gateway-mode <mode>] [--gateway-network <net>] [--ack-vendor <v> --ack-origin <o> --ack-model <m> --ack-terms <d>] [--ledger-dir <dir>]
  pos authoring-helper validate-draft <draft.json> --session <session.json> --context <context.json> [--warning <text>]
  pos authoring-helper spend-check --dir <dir> --day <YYYY-MM-DD> --prompt-bytes <n> --max-output-tokens <n> --input-price <n> --output-price <n> --daily-cap <n> [--actual-micros <n>]
  pos authoring-helper serve --gateway <loopback-addr> --actor <ulid> --config <provider-secrets.toml> --ledger-dir <dir> [--port <port>] [--token-file <path>]";

pub(crate) fn handle_cli(args: &[String]) -> Result<(), Box<dyn Error>> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    match command.as_str() {
        "sanitize" => cmd_sanitize(rest),
        "check-config" => cmd_check_config(rest),
        "validate-draft" => cmd_validate_draft(rest),
        "spend-check" => cmd_spend_check(rest),
        "serve" => cmd_serve(rest),
        _ => Err(USAGE.into()),
    }
}

fn take_value<'a>(iter: &mut std::slice::Iter<'a, String>) -> Result<&'a str, Box<dyn Error>> {
    iter.next().map(String::as_str).ok_or_else(|| USAGE.into())
}

fn read_bounded(
    path: &Path,
    max_bytes: usize,
    too_large_code: &'static str,
) -> Result<Vec<u8>, AuthoringError> {
    let io_err = |error| AuthoringError::new("io-error", format!("failed to read file: {error}"));
    let file = File::open(path).map_err(io_err)?;
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(io_err)?;
    if bytes.len() > max_bytes {
        return Err(AuthoringError::new(
            too_large_code,
            format!("file exceeds maximum {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

fn cmd_sanitize(args: &[String]) -> Result<(), Box<dyn Error>> {
    let (path, strict_no_urls) = match args {
        [path] => (path.as_str(), false),
        [path, flag] if flag == "--strict-no-urls" => (path.as_str(), true),
        _ => return Err(USAGE.into()),
    };
    let bytes = read_bounded(Path::new(path), MAX_USER_TEXT_BYTES, "input-too-large")?;
    let sanitized = sanitize_user_bytes(&bytes, strict_no_urls)?;
    let out = json!({
        "text": sanitized.text,
        "warnings": sanitized.warnings,
    });
    output_stdout!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    Ok(())
}

struct CheckConfigArgs<'a> {
    path: &'a str,
    gateway_mode: &'a str,
    gateway_network: &'a str,
    ack: Option<HostedDisclosureAck>,
    ledger_dir: Option<&'a str>,
}

fn parse_check_config_args(args: &[String]) -> Result<CheckConfigArgs<'_>, Box<dyn Error>> {
    let [path, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let mut gateway_mode = "local";
    let mut gateway_network = "denied";
    let mut vendor = None;
    let mut origin = None;
    let mut model = None;
    let mut terms = None;
    let mut ledger_dir = None;
    let mut iter = rest.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--gateway-mode" => gateway_mode = take_value(&mut iter)?,
            "--gateway-network" => gateway_network = take_value(&mut iter)?,
            "--ack-vendor" => vendor = Some(take_value(&mut iter)?.to_owned()),
            "--ack-origin" => origin = Some(take_value(&mut iter)?.to_owned()),
            "--ack-model" => model = Some(take_value(&mut iter)?.to_owned()),
            "--ack-terms" => terms = Some(take_value(&mut iter)?.to_owned()),
            "--ledger-dir" => ledger_dir = Some(take_value(&mut iter)?),
            _ => return Err(USAGE.into()),
        }
    }
    let ack = match (vendor, origin, model, terms) {
        (Some(vendor_id), Some(endpoint_origin), Some(model_id), Some(vendor_terms_digest)) => {
            Some(HostedDisclosureAck {
                vendor_id,
                endpoint_origin,
                model_id,
                vendor_terms_digest,
            })
        }
        (None, None, None, None) => None,
        _ => return Err(USAGE.into()),
    };
    Ok(CheckConfigArgs {
        path,
        gateway_mode,
        gateway_network,
        ack,
        ledger_dir,
    })
}

fn cmd_check_config(args: &[String]) -> Result<(), Box<dyn Error>> {
    let parsed = parse_check_config_args(args)?;
    let secrets = load_provider_secrets(Path::new(parsed.path))?;
    let summary = match &secrets.active_provider {
        ActiveProvider::None => json!({ "active_provider": "none" }),
        ActiveProvider::LocalHttp(cfg) => json!({
            "active_provider": "local_http",
            "base_url": cfg.base_url,
            "model_id": cfg.model_id,
            "max_output_tokens": cfg.max_output_tokens,
        }),
        ActiveProvider::HostedHttp(cfg) => {
            check_hosted_policy(
                cfg,
                parsed.gateway_mode,
                parsed.gateway_network,
                parsed.ack.as_ref(),
            )?;
            json!({
                "active_provider": "hosted_http",
                "vendor_id": cfg.vendor_id,
                "endpoint_origin": cfg.endpoint_origin,
                "model_id": cfg.model_id,
                "api_key_configured": true,
                "daily_spend_cap_usd_micros": cfg.daily_spend_cap_usd_micros,
                "input_price_usd_micros_per_million_tokens": cfg.input_price_usd_micros_per_million_tokens,
                "output_price_usd_micros_per_million_tokens": cfg.output_price_usd_micros_per_million_tokens,
                "max_output_tokens": cfg.max_output_tokens,
            })
        }
    };
    let ledger_state = match parsed.ledger_dir {
        Some(dir) => SpendLedger::new(dir).read_state()?,
        None => None,
    };
    output_stdout!(
        "{}",
        json!({
            "provider": summary,
            "ledger_utc_day": ledger_state.map(|state| state.utc_day),
        })
    );
    Ok(())
}

fn cmd_validate_draft(args: &[String]) -> Result<(), Box<dyn Error>> {
    let [draft_path, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let mut session_path = None;
    let mut context_path = None;
    let mut warnings = Vec::new();
    let mut iter = rest.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--session" => session_path = Some(take_value(&mut iter)?),
            "--context" => context_path = Some(take_value(&mut iter)?),
            "--warning" => warnings.push(take_value(&mut iter)?.to_owned()),
            _ => return Err(USAGE.into()),
        }
    }
    let (Some(session_file), Some(context_file)) = (session_path, context_path) else {
        return Err(USAGE.into());
    };
    let draft_bytes = read_bounded(
        Path::new(draft_path),
        MAX_MODEL_OUTPUT_BYTES,
        "model-output-too-large",
    )?;
    let session_bytes = read_bounded(
        Path::new(session_file),
        MAX_CONTEXT_FILE_BYTES,
        "context-too-large",
    )?;
    let context_bytes = read_bounded(
        Path::new(context_file),
        MAX_CONTEXT_FILE_BYTES,
        "context-too-large",
    )?;
    let ctx = GatewayBindingContext::from_gateway_json(&session_bytes, &context_bytes)?;
    let validated = parse_and_validate_nl_draft(&draft_bytes, &ctx, &warnings)?;
    output_stdout!(
        "{}",
        serde_json::to_string_pretty(&validated).unwrap_or_default()
    );
    Ok(())
}

struct SpendCheckArgs<'a> {
    dir: &'a str,
    day: &'a str,
    prompt_bytes: usize,
    max_output_tokens: u32,
    input_price: u64,
    output_price: u64,
    daily_cap: u64,
    actual_micros: Option<u64>,
}

fn parse_spend_check_args(args: &[String]) -> Result<SpendCheckArgs<'_>, Box<dyn Error>> {
    let mut dir = None;
    let mut day = None;
    let mut prompt_bytes = None;
    let mut max_output_tokens = None;
    let mut input_price = None;
    let mut output_price = None;
    let mut daily_cap = None;
    let mut actual_micros = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--dir" => dir = Some(take_value(&mut iter)?),
            "--day" => day = Some(take_value(&mut iter)?),
            "--prompt-bytes" => prompt_bytes = Some(take_value(&mut iter)?.parse()?),
            "--max-output-tokens" => max_output_tokens = Some(take_value(&mut iter)?.parse()?),
            "--input-price" => input_price = Some(take_value(&mut iter)?.parse()?),
            "--output-price" => output_price = Some(take_value(&mut iter)?.parse()?),
            "--daily-cap" => daily_cap = Some(take_value(&mut iter)?.parse()?),
            "--actual-micros" => actual_micros = Some(take_value(&mut iter)?.parse()?),
            _ => return Err(USAGE.into()),
        }
    }
    let (
        Some(dir),
        Some(day),
        Some(prompt_bytes),
        Some(max_output_tokens),
        Some(input_price),
        Some(output_price),
        Some(daily_cap),
    ) = (
        dir,
        day,
        prompt_bytes,
        max_output_tokens,
        input_price,
        output_price,
        daily_cap,
    )
    else {
        return Err(USAGE.into());
    };
    Ok(SpendCheckArgs {
        dir,
        day,
        prompt_bytes,
        max_output_tokens,
        input_price,
        output_price,
        daily_cap,
        actual_micros,
    })
}

fn cmd_spend_check(args: &[String]) -> Result<(), Box<dyn Error>> {
    let parsed = parse_spend_check_args(args)?;
    let worst_case = SpendLedger::worst_case_cost_usd_micros(
        parsed.prompt_bytes,
        parsed.max_output_tokens,
        parsed.input_price,
        parsed.output_price,
    )?;
    let ledger = SpendLedger::new(parsed.dir);
    let reservation = ledger.reserve(parsed.day, worst_case, parsed.daily_cap)?;
    if let Some(actual) = parsed.actual_micros {
        let reconciled = ledger.reconcile(&reservation, actual)?;
        output_stdout!(
            "{}",
            json!({
                "reserved_usd_micros": reconciled.reserved_usd_micros,
                "spent_usd_micros": reconciled.spent_usd_micros,
            })
        );
    } else {
        output_stdout!(
            "{}",
            json!({
                "reserved_usd_micros": reservation.reserved_usd_micros,
            })
        );
    }
    Ok(())
}

struct ServeArgs<'a> {
    gateway: SocketAddr,
    actor: &'a str,
    config_path: &'a str,
    ledger_dir: &'a str,
    port: u16,
    token_file: Option<&'a str>,
}

fn parse_serve_args(args: &[String]) -> Result<ServeArgs<'_>, Box<dyn Error>> {
    let mut gateway = None;
    let mut actor = None;
    let mut config_path = None;
    let mut ledger_dir = None;
    let mut port: u16 = 0;
    let mut token_file = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--gateway" => gateway = Some(take_value(&mut iter)?.parse::<SocketAddr>()?),
            "--actor" => actor = Some(take_value(&mut iter)?),
            "--config" => config_path = Some(take_value(&mut iter)?),
            "--ledger-dir" => ledger_dir = Some(take_value(&mut iter)?),
            "--port" => port = take_value(&mut iter)?.parse()?,
            "--token-file" => token_file = Some(take_value(&mut iter)?),
            _ => return Err(USAGE.into()),
        }
    }
    let (Some(gateway), Some(actor), Some(config_path), Some(ledger_dir)) =
        (gateway, actor, config_path, ledger_dir)
    else {
        return Err(USAGE.into());
    };
    if !super::server::is_canonical_ulid(actor) {
        return Err(AuthoringError::new(
            "invalid-input",
            "actor must be a canonical uppercase ULID",
        )
        .into());
    }
    Ok(ServeArgs {
        gateway,
        actor,
        config_path,
        ledger_dir,
        port,
        token_file,
    })
}

pub(super) fn build_serve_router(
    args: &[String],
) -> Result<(axum::Router, u16, String), Box<dyn Error>> {
    let parsed = parse_serve_args(args)?;
    let secrets = load_provider_secrets(Path::new(parsed.config_path))?;
    let gateway = ReadOnlyGatewayClient::new(parsed.gateway)?;
    let bootstrap_code = generate_token_hex64()?;
    let helper_token = generate_token_hex64()?;
    if let Some(token_path) = parsed.token_file {
        write_private_token_file(Path::new(token_path), &helper_token)?;
    }
    let state = Arc::new(AuthoringServerState::new(
        parsed.actor.to_owned(),
        secrets,
        gateway,
        SpendLedger::new(parsed.ledger_dir),
        Arc::new(LoopbackCompletionTransport::new()),
        Arc::new(SystemUtcDayClock),
        bootstrap_code.clone(),
        helper_token,
    ));
    Ok((authoring_router(state), parsed.port, bootstrap_code))
}

fn cmd_serve(args: &[String]) -> Result<(), Box<dyn Error>> {
    let (app, port, bootstrap_code) = build_serve_router(args)?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .and_then(|runtime| {
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
                let bound = listener.local_addr()?;
                output_stdout!("listening on http://{bound}");
                output_stdout!("bootstrap_code {bootstrap_code}");
                axum::serve(listener, app).await
            })
        })
        .map_err(Into::into)
}
