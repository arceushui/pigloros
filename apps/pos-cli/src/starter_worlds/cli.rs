//! Offline CLI handler for `pos starter-worlds`.

use std::{error::Error, fs, path::Path};

use serde_json::json;

use super::{
    bind::{bind_template, BindOptions, GatewayBindingContext},
    find_bundled_template, list_gallery,
    template::parse_and_verify_template,
    StarterWorldError,
};

const USAGE: &str = "\
Usage: pos starter-worlds list [--json]
       pos starter-worlds show <template-id>
       pos starter-worlds verify <template-file>
       pos starter-worlds bind <template-id> --session <file> --context <file> [--actor <ulid>] [--consent <ulid>] [--world-body <ulid>] [--require-export-consent] [--strict-single-consent]";

/// Dispatch `pos starter-worlds <subcommand>`.
///
/// # Errors
/// Returns a usage string or a typed starter-world verification/binding error.
pub(super) fn handle_cli(args: &[String]) -> Result<(), Box<dyn Error>> {
    match args.first().map(String::as_str) {
        Some("list") => cmd_list(&args[1..]),
        Some("show") => cmd_show(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("bind") => cmd_bind(&args[1..]),
        _ => Err(USAGE.into()),
    }
}

fn cmd_list(args: &[String]) -> Result<(), Box<dyn Error>> {
    let as_json = match args {
        [] => false,
        [flag] if flag == "--json" => true,
        _ => return Err(USAGE.into()),
    };
    let gallery = list_gallery()?;
    if as_json {
        let items: Vec<_> = gallery
            .iter()
            .map(|entry| {
                json!({
                    "template_id": entry.template.header.template_id,
                    "source_kind": entry.template.header.source_kind,
                    "template_digest": entry.template.header.template_digest,
                    "title": entry.title,
                    "summary": entry.summary,
                    "required_plugins": entry.template.body.required_plugins,
                })
            })
            .collect();
        output_stdout!("{}", serde_json::to_string_pretty(&items)?);
    } else {
        for entry in gallery {
            output_stdout!(
                "{}\t{}\t{}\t{}",
                entry.template.header.template_id,
                entry.template.header.source_kind,
                entry.template.header.template_digest,
                entry.title
            );
        }
    }
    Ok(())
}

fn cmd_show(args: &[String]) -> Result<(), Box<dyn Error>> {
    let [template_id] = args else {
        return Err(USAGE.into());
    };
    let entry = find_bundled_template(template_id)?;
    output_stdout!("{}", entry.raw_json.trim_end());
    Ok(())
}

fn read_bounded_file(path: &Path, label: &str) -> Result<Vec<u8>, StarterWorldError> {
    fs::read(path).map_err(|error| {
        StarterWorldError::new("io-error", format!("failed to read {label}: {error}"))
    })
}

fn cmd_verify(args: &[String]) -> Result<(), Box<dyn Error>> {
    let [path] = args else {
        return Err(USAGE.into());
    };
    let bytes = read_bounded_file(Path::new(path), path)?;
    let verified = parse_and_verify_template(&bytes)?;
    output_stdout!(
        "verified {}\t{}\t{}",
        verified.header.template_id,
        verified.header.source_kind,
        verified.header.template_digest
    );
    Ok(())
}

fn take_value<'a>(args: &'a [String], index: &mut usize) -> Result<&'a str, Box<dyn Error>> {
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| USAGE.into())
}

fn cmd_bind(args: &[String]) -> Result<(), Box<dyn Error>> {
    let [template_id, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let mut session_path: Option<&str> = None;
    let mut context_path: Option<&str> = None;
    let mut options = BindOptions::default();
    let mut index = 0;
    while index < rest.len() {
        match rest[index].as_str() {
            "--session" => session_path = Some(take_value(rest, &mut index)?),
            "--context" => context_path = Some(take_value(rest, &mut index)?),
            "--actor" => options.actor_entity_id = Some(take_value(rest, &mut index)?.to_owned()),
            "--consent" => options.consent_ref = Some(take_value(rest, &mut index)?.to_owned()),
            "--world-body" => {
                options.world_body_id = Some(take_value(rest, &mut index)?.to_owned());
            }
            "--require-export-consent" => options.require_export_permitted = true,
            "--strict-single-consent" => options.strict_single_consent = true,
            _ => return Err(USAGE.into()),
        }
        index += 1;
    }
    let (Some(session_file), Some(context_file)) = (session_path, context_path) else {
        return Err(USAGE.into());
    };
    let entry = find_bundled_template(template_id)?;
    let session_bytes = read_bounded_file(Path::new(session_file), session_file)?;
    let context_bytes = read_bounded_file(Path::new(context_file), context_file)?;
    let ctx = GatewayBindingContext::from_gateway_json(&session_bytes, &context_bytes)?;
    let bundle = bind_template(&entry.template, &ctx, &options)?;
    output_stdout!("{}", serde_json::to_string_pretty(&bundle)?);
    Ok(())
}
