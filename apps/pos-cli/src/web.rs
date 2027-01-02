//! `pos web`: serve the client folder on loopback and pass the API calls on to the Gateway.

pub mod client_folder;
pub mod proxy;
pub mod server;
pub mod setup;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::{
    collections::BTreeMap, error::Error, net::SocketAddr, path::Path, sync::Arc, time::Duration,
};

use axum::{extract::Request, Router};

use client_folder::ClientFolder;

const USAGE: &str = "Usage: pos web <client-folder> [--port <port>] [--gateway <loopback-address>] [--authoring-helper <loopback-address>]\n       pos web check <client-folder> --setup <setup-document>\n       pos web setup-files <client-folder> --out <directory>";
const DEFAULT_PORT: u16 = 8081;
const DEFAULT_GATEWAY: &str = "127.0.0.1:8080";
/// How long a call waits for the Gateway's answer, and for each further piece of it.
const ANSWER_TIMEOUT: Duration = Duration::from_mins(1);

/// Run `pos web`, `pos web check` or `pos web setup-files`.
///
/// # Errors
/// Returns the usage line, a refused client folder or setup document, or a failed listener.
pub(crate) fn handle_web(args: &[String]) -> Result<(), Box<dyn Error>> {
    match args.first().map(String::as_str) {
        Some("check") => check(&args[1..]),
        Some("setup-files") => setup_files(&args[1..]),
        _ => serve(args),
    }
}

/// The flags of a command, each with its value.
type Flags<'a> = BTreeMap<&'a str, &'a str>;

/// The client folder and the flags after it, each given at most once.
fn folder_and_flags<'a>(
    args: &'a [String],
    allowed: &[&str],
) -> Result<(&'a Path, Flags<'a>), Box<dyn Error>> {
    let [folder, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let mut flags = Flags::new();
    for pair in rest.chunks(2) {
        let [flag, value] = pair else {
            return Err(USAGE.into());
        };
        let known = allowed.contains(&flag.as_str());
        if !known || flags.insert(flag.as_str(), value.as_str()).is_some() {
            return Err(USAGE.into());
        }
    }
    Ok((Path::new(folder), flags))
}

/// Print what was loaded; the manifest digest is compared with the published one.
fn describe(client: &ClientFolder) {
    output_stdout!(
        "client {}, tested with Gateway release {}\nmanifest digest {}",
        client.manifest.client_version,
        client.manifest.gateway_release,
        client.digest
    );
}

fn check(args: &[String]) -> Result<(), Box<dyn Error>> {
    let (folder, flags) = folder_and_flags(args, &["--setup"])?;
    let document = flags.get("--setup").ok_or(USAGE)?;
    let client = ClientFolder::load(folder)?;
    describe(&client);
    let granted = setup::SetupDocument::read(Path::new(document))?;
    let missing = granted.missing(&client.manifest);
    for need in &missing {
        output_stdout!("missing {need}");
    }
    missing
        .is_empty()
        .then_some(())
        .ok_or_else(|| "the setup document does not grant what this client needs".into())
}

fn setup_files(args: &[String]) -> Result<(), Box<dyn Error>> {
    let (folder, flags) = folder_and_flags(args, &["--out"])?;
    let directory = flags.get("--out").ok_or(USAGE)?;
    let client = ClientFolder::load(folder)?;
    describe(&client);
    setup::write_setup_files(&client.manifest, Path::new(directory))
}

pub(crate) fn parse_authoring_helper_addr(
    raw: Option<&str>,
) -> Result<Option<SocketAddr>, Box<dyn Error>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let addr: SocketAddr = raw.parse()?;
    if !addr.ip().is_loopback() {
        return Err("--authoring-helper takes a loopback address".into());
    }
    Ok(Some(addr))
}

pub(crate) fn authoring_proxy_routes(authoring_helper: Option<SocketAddr>) -> Router {
    authoring_helper.map_or_else(Router::new, |addr| {
        let helper = Arc::new(proxy::Gateway::new(addr, ANSWER_TIMEOUT));
        Router::new().route(
            "/authoring/{*rest}",
            axum::routing::any(move |request: Request| {
                let helper = Arc::clone(&helper);
                async move { helper.forward(request).await }
            }),
        )
    })
}

pub(crate) struct ServeOptions {
    pub(crate) port: u16,
    pub(crate) gateway: SocketAddr,
    pub(crate) authoring_helper: Option<SocketAddr>,
}

pub(crate) fn parse_serve_options(
    args: &[String],
) -> Result<(&Path, ServeOptions), Box<dyn Error>> {
    let (folder, flags) = folder_and_flags(args, &["--port", "--gateway", "--authoring-helper"])?;
    let port = flags
        .get("--port")
        .map_or(Ok(DEFAULT_PORT), |port| port.parse())?;
    let gateway: SocketAddr = flags.get("--gateway").unwrap_or(&DEFAULT_GATEWAY).parse()?;
    if !gateway.ip().is_loopback() {
        return Err("--gateway takes a loopback address".into());
    }
    let authoring_helper = parse_authoring_helper_addr(flags.get("--authoring-helper").copied())?;
    Ok((
        folder,
        ServeOptions {
            port,
            gateway,
            authoring_helper,
        },
    ))
}

fn serve(args: &[String]) -> Result<(), Box<dyn Error>> {
    let (folder, options) = parse_serve_options(args)?;
    let client = ClientFolder::load(folder)?;
    describe(&client);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .and_then(|runtime| {
            runtime.block_on(async {
                let listeners = server::Listeners::bind(options.port).await?;
                output_stdout!(
                    "listening on http://localhost:{}/ and passing /v1 and /health to {}",
                    listeners.port(),
                    options.gateway
                );
                let gateway = proxy::Gateway::new(options.gateway, ANSWER_TIMEOUT);
                let own_routes = authoring_proxy_routes(options.authoring_helper);
                let app = server::site_router(own_routes, listeners.port(), client, gateway);
                listeners.serve(app).await
            })
        })
        .map_err(Into::into)
}
