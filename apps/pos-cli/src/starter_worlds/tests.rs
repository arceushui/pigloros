use std::{collections::BTreeMap, error::Error, fs};

use serde_json::{json, Value as JsonValue};

use super::{
    bind::{bind_template, AdmittedPlugin, BindOptions, GatewayBindingContext, SessionConsent},
    cbor::{
        encode_canonical_cbor, parse_strict_json, template_body_digest, StrictJsonValue,
        MAX_JSON_DEPTH, MAX_SAFE_JSON_INT,
    },
    draft_bundle::{
        build_validator_from_openapi, validate_draft_bundle, validate_draft_bundle_with,
    },
    find_bundled_template, handle_cli, list_gallery,
    template::{
        is_domain_key, is_hex64, parse_and_verify_template, MAX_OPTION_SPEC_TEMPLATES,
        MAX_REQUIRED_PLUGINS, MAX_TEMPLATE_BYTES,
    },
    StarterWorldError,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ACTOR_A: &str = "01JC0GATEWAYF1XTVREACT0R00";
const ACTOR_B: &str = "01JC0GATEWAYF1XTVREACT0R01";
const GOVERNANCE: &str = "01JC0GATEWAYW90G0VERNANCE1";
const CONSENT_LOW: &str = "01JC0GATEWAYW90C0NSENT0001";
const CONSENT_HIGH: &str = "01JC0GATEWAYW90C0NSENT0002";
const CONSENT_REVOKED: &str = "01JC0GATEWAYW90C0NSENT0009";
const BODY_A: &str = "01JC0GATEWAYF1XTVREB0DY000";
const BODY_B: &str = "01JC0GATEWAYF1XTVREB0DY001";

fn sample_context() -> GatewayBindingContext {
    GatewayBindingContext {
        actor_entity_ids: vec![ACTOR_A.to_owned()],
        consents: vec![
            SessionConsent {
                consent_ref: CONSENT_LOW.to_owned(),
                state: "granted".to_owned(),
                export_permitted: false,
            },
            SessionConsent {
                consent_ref: CONSENT_REVOKED.to_owned(),
                state: "revoked".to_owned(),
                export_permitted: true,
            },
        ],
        governance_record_id: Some(GOVERNANCE.to_owned()),
        admitted_plugins: vec![
            AdmittedPlugin {
                plugin_id: "gateway-world-actions".to_owned(),
                version: "0.1.0".to_owned(),
            },
            AdmittedPlugin {
                plugin_id: "society-area-a".to_owned(),
                version: "0.1.0".to_owned(),
            },
            AdmittedPlugin {
                plugin_id: "society-area-b".to_owned(),
                version: "0.1.0".to_owned(),
            },
            AdmittedPlugin {
                plugin_id: "society-area-c".to_owned(),
                version: "0.1.0".to_owned(),
            },
        ],
        world_bodies: vec![BODY_A.to_owned()],
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        drop(write!(&mut out, "{byte:02x}"));
    }
    out
}

fn signed_template_bytes(body: &JsonValue, template_id: &str) -> TestResult<Vec<u8>> {
    let body_bytes = serde_json::to_vec(body)?;
    let strict_body = parse_strict_json(&body_bytes)?;
    let digest = template_body_digest(&strict_body);
    let doc = json!({
        "header": {
            "schema_version": 1,
            "template_id": template_id,
            "source_kind": "starter-template",
            "template_digest": digest,
        },
        "body": body,
    });
    Ok(serde_json::to_vec(&doc)?)
}

fn assert_code<T: std::fmt::Debug>(result: Result<T, StarterWorldError>, expected: &str) {
    let err = result.err();
    assert!(err.is_some(), "expected error {expected}, got Ok");
    if let Some(error) = err {
        assert_eq!(error.code, expected, "unexpected error: {error}");
        assert!(error.to_string().contains(expected));
    }
}

#[test]
fn canonical_cbor_matches_rfc8949_length_first_golden_vector() -> TestResult {
    let raw = br#"{"aa":1,"z":-1,"b":[0,24,256,65536,9007199254740991,-9007199254740991,true,false,null]}"#;
    let parsed = parse_strict_json(raw)?;
    let encoded = encode_canonical_cbor(&parsed);
    assert_eq!(
        hex_bytes(&encoded),
        "a36162890018181901001a000100001b001fffffffffffff3b001ffffffffffffef5f4f6617a2062616101"
    );
    assert_eq!(
        template_body_digest(&parsed),
        "8dd98d13563f3fbecca2c223d4f12ce4c2bc2550c6c02f1112d61461195612ea"
    );
    let serde_val = parsed.to_serde_value();
    assert_eq!(serde_val["aa"], json!(1));
    assert_eq!(serde_val["z"], json!(-1));
    assert_eq!(serde_val["b"][6], json!(true));
    assert_eq!(serde_val["b"][7], json!(false));
    assert_eq!(serde_val["b"][8], JsonValue::Null);
    Ok(())
}

#[test]
fn strict_json_rejects_floats_negative_zero_overflow_duplicates_and_deep_nesting() -> TestResult {
    for bad_number in [
        b"1.5".as_slice(),
        b"1.0".as_slice(),
        b"1e2".as_slice(),
        b"-0".as_slice(),
        b"-0.0".as_slice(),
        b"9007199254740992".as_slice(),
        b"-9007199254740992".as_slice(),
        b"18446744073709551615".as_slice(),
    ] {
        assert_code(parse_strict_json(bad_number), "non-safe-integer");
    }

    assert_eq!(
        parse_strict_json(format!("{MAX_SAFE_JSON_INT}").as_bytes())?,
        StrictJsonValue::Int(MAX_SAFE_JSON_INT)
    );
    assert_eq!(
        parse_strict_json(format!("-{MAX_SAFE_JSON_INT}").as_bytes())?,
        StrictJsonValue::Int(-MAX_SAFE_JSON_INT)
    );
    assert_code(parse_strict_json(br#"{"a":1,"a":2}"#), "duplicate-json-key");
    assert_code(parse_strict_json(b"{"), "invalid-json");
    assert_code(parse_strict_json(b"1 2"), "invalid-json");

    let ok_array = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_strict_json(ok_array.as_bytes()).is_ok());
    let deep_array = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_code(
        parse_strict_json(deep_array.as_bytes()),
        "json-depth-exceeded",
    );

    let mut deep_obj = String::from("0");
    for _ in 0..=MAX_JSON_DEPTH {
        deep_obj = format!("{{\"a\":{deep_obj}}}");
    }
    assert_code(
        parse_strict_json(deep_obj.as_bytes()),
        "json-depth-exceeded",
    );

    // Exercise StrictJsonValue::Object directly with empty map.
    let empty_obj = StrictJsonValue::Object(BTreeMap::new());
    assert_eq!(encode_canonical_cbor(&empty_obj), vec![0xa0]);
    Ok(())
}

#[test]
fn gallery_templates_verify_and_enforce_exact_size_bounds() -> TestResult {
    let gallery = list_gallery()?;
    assert_eq!(gallery.len(), 4);
    for entry in &gallery {
        assert_eq!(entry.template.header.source_kind, "starter-template");
        assert!(is_hex64(&entry.template.header.template_digest));
        let found = find_bundled_template(&entry.template.header.template_id)?;
        assert_eq!(found.template, entry.template);
    }
    assert_code(find_bundled_template("no-such-world"), "unknown-template");

    // Exact 131,072-byte limit passes; 131,073 bytes fails closed.
    let base = gallery[0].raw_json.as_bytes();
    let pad = MAX_TEMPLATE_BYTES - base.len();
    let mut exact = Vec::with_capacity(MAX_TEMPLATE_BYTES);
    exact.extend_from_slice(base);
    exact.resize(base.len() + pad, b' ');
    assert_eq!(exact.len(), MAX_TEMPLATE_BYTES);
    assert!(parse_and_verify_template(&exact).is_ok());

    exact.push(b' ');
    assert_eq!(exact.len(), MAX_TEMPLATE_BYTES + 1);
    assert_code(parse_and_verify_template(&exact), "template-too-large");
    Ok(())
}

#[test]
fn template_validation_rejects_malformed_headers_and_bodies() -> TestResult {
    assert!(!is_domain_key(""));
    assert!(!is_domain_key("Upper"));
    assert!(!is_domain_key(&"a".repeat(129)));
    assert!(is_domain_key("society-area-a_1.0"));
    assert!(!is_hex64("short"));
    assert!(!is_hex64(&"A".repeat(64)));

    assert_code(parse_and_verify_template(b"[]"), "invalid-template");
    assert_code(
        parse_and_verify_template(br#"{"header":{},"body":{},"extra":1}"#),
        "invalid-template",
    );

    let valid_entry = find_bundled_template("housing-zoning-reform")?;
    let mut raw: JsonValue = serde_json::from_str(valid_entry.raw_json)?;

    // Tampered digest fails closed.
    raw["header"]["template_digest"] = json!("0".repeat(64));
    assert_code(
        parse_and_verify_template(&serde_json::to_vec(&raw)?),
        "template-digest-mismatch",
    );

    // Non-hex64 digest.
    raw["header"]["template_digest"] = json!("not-hex");
    assert_code(
        parse_and_verify_template(&serde_json::to_vec(&raw)?),
        "invalid-template",
    );

    // Wrong source_kind.
    raw["header"]["source_kind"] = json!("nl-draft");
    assert_code(
        parse_and_verify_template(&serde_json::to_vec(&raw)?),
        "invalid-template",
    );

    // Invalid template_id forms.
    for bad_id in ["", "BadId", "-leading", &"a".repeat(65)] {
        let mut clone: JsonValue = serde_json::from_str(valid_entry.raw_json)?;
        clone["header"]["template_id"] = json!(bad_id);
        assert_code(
            parse_and_verify_template(&serde_json::to_vec(&clone)?),
            "invalid-template",
        );
    }

    // Non-string header field and unsupported schema_version.
    let mut non_str_id: JsonValue = serde_json::from_str(valid_entry.raw_json)?;
    non_str_id["header"]["template_id"] = json!(123);
    assert_code(
        parse_and_verify_template(&serde_json::to_vec(&non_str_id)?),
        "invalid-template",
    );

    let mut bad_ver: JsonValue = serde_json::from_str(valid_entry.raw_json)?;
    bad_ver["header"]["schema_version"] = json!(2);
    assert_code(
        parse_and_verify_template(&serde_json::to_vec(&bad_ver)?),
        "unsupported-template-version",
    );

    // Body structural rejections.
    let body_base = &serde_json::from_str::<JsonValue>(valid_entry.raw_json)?["body"];
    let mut not_arr = body_base.clone();
    not_arr["required_plugins"] = json!("gateway-world-actions");
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&not_arr, "t1")?),
        "invalid-template",
    );

    let mut empty_plugins = body_base.clone();
    empty_plugins["required_plugins"] = json!([]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&empty_plugins, "t1")?),
        "invalid-template",
    );

    let mut too_many_plugins = body_base.clone();
    let many: Vec<String> = (0..=MAX_REQUIRED_PLUGINS)
        .map(|idx| format!("p{idx:02}"))
        .collect();
    too_many_plugins["required_plugins"] = json!(many);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&too_many_plugins, "t1")?),
        "invalid-template",
    );

    let mut non_str_plugin = body_base.clone();
    non_str_plugin["required_plugins"] = json!([1]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&non_str_plugin, "t1")?),
        "invalid-template",
    );

    let mut bad_domain_plugin = body_base.clone();
    bad_domain_plugin["required_plugins"] = json!(["BadPlugin"]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&bad_domain_plugin, "t1")?),
        "invalid-template",
    );

    let mut unsorted_plugins = body_base.clone();
    unsorted_plugins["required_plugins"] = json!(["society-area-b", "society-area-a"]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&unsorted_plugins, "t1")?),
        "invalid-template",
    );

    let mut bad_pref = body_base.clone();
    bad_pref["preference_template"] = json!([]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&bad_pref, "t1")?),
        "invalid-template",
    );

    let mut bad_opts_type = body_base.clone();
    bad_opts_type["option_spec_templates"] = json!({});
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&bad_opts_type, "t1")?),
        "invalid-template",
    );

    let mut empty_opts = body_base.clone();
    empty_opts["option_spec_templates"] = json!([]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&empty_opts, "t1")?),
        "invalid-template",
    );

    let mut too_many_opts = body_base.clone();
    too_many_opts["option_spec_templates"] = json!(vec![json!({}); MAX_OPTION_SPEC_TEMPLATES + 1]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&too_many_opts, "t1")?),
        "invalid-template",
    );

    let mut non_obj_opt = body_base.clone();
    non_obj_opt["option_spec_templates"] = json!(["not-an-object"]);
    assert_code(
        parse_and_verify_template(&signed_template_bytes(&non_obj_opt, "t1")?),
        "invalid-template",
    );
    Ok(())
}

#[test]
fn bind_resolves_all_gallery_worlds_and_enforces_placeholder_rules() -> TestResult {
    let ctx = sample_context();
    for entry in list_gallery()? {
        let bundle = bind_template(&entry.template, &ctx, &BindOptions::default())?;
        assert_eq!(bundle["schema_version"], json!(1));
        assert_eq!(bundle["source_kind"], json!("starter-template"));
        assert_eq!(
            bundle["template_digest"],
            json!(entry.template.header.template_digest)
        );
        assert_eq!(
            bundle["scenario_room_draft"]["descriptor"]["governance_ref"],
            json!(GOVERNANCE)
        );
        assert_eq!(
            bundle["scenario_room_draft"]["descriptor"]["privacy_export_ref"],
            json!(CONSENT_LOW)
        );
    }

    // Context JSON parsing error paths.
    assert_code(
        GatewayBindingContext::from_gateway_json(b"{", b"{}"),
        "invalid-session-context",
    );
    assert_code(
        GatewayBindingContext::from_gateway_json(
            br#"{"principal":{"entity_ids":[]},"consents":[]}"#,
            b"{",
        ),
        "invalid-authoring-context",
    );

    let entry = find_bundled_template("housing-zoning-reform")?;

    // Actor disambiguation and failures.
    let mut multi_actor = sample_context();
    multi_actor.actor_entity_ids = vec![ACTOR_A.to_owned(), ACTOR_B.to_owned()];
    assert_code(
        bind_template(&entry.template, &multi_actor, &BindOptions::default()),
        "ambiguous-actor",
    );
    assert!(bind_template(
        &entry.template,
        &multi_actor,
        &BindOptions {
            actor_entity_id: Some(ACTOR_B.to_owned()),
            ..BindOptions::default()
        },
    )
    .is_ok());
    assert_code(
        bind_template(
            &entry.template,
            &multi_actor,
            &BindOptions {
                actor_entity_id: Some("01JC0GATEWAYF1XTVREACT0R99".to_owned()),
                ..BindOptions::default()
            },
        ),
        "invalid-actor",
    );
    let mut no_actor = sample_context();
    no_actor.actor_entity_ids.clear();
    assert_code(
        bind_template(&entry.template, &no_actor, &BindOptions::default()),
        "missing-actor",
    );

    // Governance null fails closed.
    let mut no_gov = sample_context();
    no_gov.governance_record_id = None;
    assert_code(
        bind_template(&entry.template, &no_gov, &BindOptions::default()),
        "missing-governance-record",
    );

    // Consent filtering, highest-ULID tie-break, strict disambiguation, and explicit selection.
    let mut multi_consent = sample_context();
    multi_consent.consents.push(SessionConsent {
        consent_ref: CONSENT_HIGH.to_owned(),
        state: "granted".to_owned(),
        export_permitted: true,
    });
    let highest = bind_template(&entry.template, &multi_consent, &BindOptions::default())?;
    assert_eq!(
        highest["scenario_room_draft"]["descriptor"]["privacy_export_ref"],
        json!(CONSENT_HIGH)
    );
    assert_code(
        bind_template(
            &entry.template,
            &multi_consent,
            &BindOptions {
                strict_single_consent: true,
                ..BindOptions::default()
            },
        ),
        "ambiguous-consent",
    );
    let explicit_low = bind_template(
        &entry.template,
        &multi_consent,
        &BindOptions {
            consent_ref: Some(CONSENT_LOW.to_owned()),
            ..BindOptions::default()
        },
    )?;
    assert_eq!(
        explicit_low["scenario_room_draft"]["descriptor"]["privacy_export_ref"],
        json!(CONSENT_LOW)
    );
    assert_code(
        bind_template(
            &entry.template,
            &multi_consent,
            &BindOptions {
                consent_ref: Some(CONSENT_REVOKED.to_owned()),
                ..BindOptions::default()
            },
        ),
        "missing-consent",
    );
    assert_code(
        bind_template(
            &entry.template,
            &sample_context(),
            &BindOptions {
                require_export_permitted: true,
                ..BindOptions::default()
            },
        ),
        "missing-consent",
    );

    // Numeric SemVer sorting chooses 1.10.0 over 1.2.0 and ignores malformed versions.
    let mut semver_ctx = sample_context();
    semver_ctx.admitted_plugins.extend([
        AdmittedPlugin {
            plugin_id: "society-area-a".to_owned(),
            version: "1.2.0".to_owned(),
        },
        AdmittedPlugin {
            plugin_id: "society-area-a".to_owned(),
            version: "1.10.0".to_owned(),
        },
        AdmittedPlugin {
            plugin_id: "society-area-a".to_owned(),
            version: "01.99.0".to_owned(),
        },
        AdmittedPlugin {
            plugin_id: "society-area-a".to_owned(),
            version: "9.9".to_owned(),
        },
        AdmittedPlugin {
            plugin_id: "society-area-a".to_owned(),
            version: "9.9.9.9".to_owned(),
        },
        AdmittedPlugin {
            plugin_id: "society-area-a".to_owned(),
            version: "9.a.0".to_owned(),
        },
    ]);
    let semver_bound = bind_template(&entry.template, &semver_ctx, &BindOptions::default())?;
    assert_eq!(
        semver_bound["scenario_room_draft"]["descriptor"]["plugins"][1]["version"],
        json!("1.10.0")
    );

    // Missing required plugin fails closed.
    let mut missing_plugin = sample_context();
    missing_plugin
        .admitted_plugins
        .retain(|plugin| plugin.plugin_id != "society-area-c");
    assert_code(
        bind_template(&entry.template, &missing_plugin, &BindOptions::default()),
        "missing-required-plugin",
    );

    // Undeclared plugin placeholder and unknown placeholder.
    let raw_doc: JsonValue = serde_json::from_str(entry.raw_json)?;
    let mut undeclared_body = raw_doc["body"].clone();
    undeclared_body["scenario_room_template"]["descriptor"]["plugins"][0]["version"] =
        json!("$ADMITTED_PLUGIN_VERSION:unlisted-plugin");
    let undeclared_tpl =
        parse_and_verify_template(&signed_template_bytes(&undeclared_body, "undeclared")?)?;
    assert_code(
        bind_template(&undeclared_tpl, &sample_context(), &BindOptions::default()),
        "undeclared-plugin-placeholder",
    );

    let mut unknown_body = raw_doc["body"].clone();
    unknown_body["option_spec_templates"][0]["options"][0]["label"] = json!("$UNKNOWN_TOKEN");
    let unknown_tpl =
        parse_and_verify_template(&signed_template_bytes(&unknown_body, "unknown-ph")?)?;
    assert_code(
        bind_template(&unknown_tpl, &sample_context(), &BindOptions::default()),
        "unknown-placeholder",
    );

    // $WORLD_BODY_ID binding and error paths.
    let mut wb_body = raw_doc["body"].clone();
    wb_body["scenario_room_template"]["descriptor"]["participants"]
        .as_array_mut()
        .ok_or("participants array")?
        .push(json!({"entity_id": "$WORLD_BODY_ID", "kind": "world-body"}));
    let wb_tpl = parse_and_verify_template(&signed_template_bytes(&wb_body, "world-body")?)?;
    let wb_bound = bind_template(&wb_tpl, &sample_context(), &BindOptions::default())?;
    assert_eq!(
        wb_bound["scenario_room_draft"]["descriptor"]["participants"][2]["entity_id"],
        json!(BODY_A)
    );

    let mut no_wb_ctx = sample_context();
    no_wb_ctx.world_bodies.clear();
    assert_code(
        bind_template(&wb_tpl, &no_wb_ctx, &BindOptions::default()),
        "missing-world-body",
    );

    let mut multi_wb_ctx = sample_context();
    multi_wb_ctx.world_bodies = vec![BODY_A.to_owned(), BODY_B.to_owned()];
    assert_code(
        bind_template(&wb_tpl, &multi_wb_ctx, &BindOptions::default()),
        "ambiguous-world-body",
    );
    let selected_wb = bind_template(
        &wb_tpl,
        &multi_wb_ctx,
        &BindOptions {
            world_body_id: Some(BODY_B.to_owned()),
            ..BindOptions::default()
        },
    )?;
    assert_eq!(
        selected_wb["scenario_room_draft"]["descriptor"]["participants"][2]["entity_id"],
        json!(BODY_B)
    );
    assert_code(
        bind_template(
            &wb_tpl,
            &multi_wb_ctx,
            &BindOptions {
                world_body_id: Some("01JC0GATEWAYF1XTVREB0DY999".to_owned()),
                ..BindOptions::default()
            },
        ),
        "missing-world-body",
    );
    Ok(())
}

#[test]
fn draft_bundle_validator_enforces_schema_provenance_bits_and_context() -> TestResult {
    assert_code(build_validator_from_openapi("{"), "schema-init-failed");
    assert_code(build_validator_from_openapi("{}"), "schema-init-failed");
    assert_code(
        build_validator_from_openapi(r#"{"components":{"schemas":{}}}"#),
        "schema-init-failed",
    );

    let entry = find_bundled_template("housing-zoning-reform")?;
    let ctx = sample_context();
    let base_bundle = bind_template(&entry.template, &ctx, &BindOptions::default())?;

    assert_code(
        validate_draft_bundle_with(None, &base_bundle, None),
        "schema-init-failed",
    );
    assert!(validate_draft_bundle(&base_bundle, None).is_ok());

    // Closed schema rejects unknown top-level field.
    let mut extra = base_bundle.clone();
    extra["unexpected"] = json!(true);
    assert_code(
        validate_draft_bundle(&extra, None),
        "schema-validation-failed",
    );

    // Provenance digest coupling.
    let mut starter_no_digest = base_bundle.clone();
    starter_no_digest["template_digest"] = JsonValue::Null;
    assert_code(
        validate_draft_bundle(&starter_no_digest, None),
        "schema-validation-failed",
    );

    let mut nl_null_digest = base_bundle.clone();
    nl_null_digest["source_kind"] = json!("nl-draft");
    nl_null_digest["template_digest"] = JsonValue::Null;
    assert!(validate_draft_bundle(&nl_null_digest, None).is_ok());

    let mut nl_with_digest = base_bundle.clone();
    nl_with_digest["source_kind"] = json!("nl-draft");
    assert_code(
        validate_draft_bundle(&nl_with_digest, None),
        "schema-validation-failed",
    );

    // Warning UTF-8 byte ceiling (100 4-byte emoji = 400 bytes > 256 bytes, though <= 256 chars).
    let mut ok_warning = base_bundle.clone();
    ok_warning["warnings"] = json!(["stripped-external-url"]);
    assert!(validate_draft_bundle(&ok_warning, None).is_ok());

    let mut wide_warning = base_bundle.clone();
    wide_warning["warnings"] = json!(["\u{1F600}".repeat(100)]);
    assert_code(
        validate_draft_bundle(&wide_warning, None),
        "schema-validation-failed",
    );

    // Reserved intervention_policy bits 1..=7 must be zero.
    let mut bad_policy = base_bundle.clone();
    bad_policy["scenario_room_draft"]["descriptor"]["intervention_policy"] = json!(2);
    assert_code(
        validate_draft_bundle(&bad_policy, None),
        "schema-validation-failed",
    );

    // Context semantic rejections: unadmitted plugin, wrong governance, revoked consent,
    // unauthorized persona, unknown world-body.
    let mut bad_plugin_ctx = ctx.clone();
    bad_plugin_ctx.admitted_plugins.pop();
    assert_code(
        validate_draft_bundle(&base_bundle, Some(&bad_plugin_ctx)),
        "schema-validation-failed",
    );

    let mut bad_gov_ctx = ctx.clone();
    bad_gov_ctx.governance_record_id = Some("01JC0GATEWAYW90G0VERNANCE9".to_owned());
    assert_code(
        validate_draft_bundle(&base_bundle, Some(&bad_gov_ctx)),
        "schema-validation-failed",
    );

    let mut bad_consent_ctx = ctx.clone();
    bad_consent_ctx.consents[0].state = "revoked".to_owned();
    assert_code(
        validate_draft_bundle(&base_bundle, Some(&bad_consent_ctx)),
        "schema-validation-failed",
    );

    let mut bad_persona_ctx = ctx.clone();
    bad_persona_ctx.actor_entity_ids = vec![ACTOR_B.to_owned()];
    assert_code(
        validate_draft_bundle(&base_bundle, Some(&bad_persona_ctx)),
        "schema-validation-failed",
    );

    let mut with_wb = base_bundle;
    with_wb["scenario_room_draft"]["descriptor"]["participants"]
        .as_array_mut()
        .ok_or("participants array")?
        .push(json!({"entity_id": BODY_B, "kind": "world-body"}));
    assert_code(
        validate_draft_bundle(&with_wb, Some(&ctx)),
        "schema-validation-failed",
    );
    Ok(())
}

#[test]
fn cli_handles_all_subcommands_flags_and_usage_errors() -> TestResult {
    let args = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    assert!(handle_cli(&args(&["list"])).is_ok());
    assert!(handle_cli(&args(&["list", "--json"])).is_ok());
    assert!(handle_cli(&args(&["list", "--bogus"])).is_err());
    assert!(handle_cli(&args(&["show", "housing-zoning-reform"])).is_ok());
    assert!(handle_cli(&args(&["show"])).is_err());
    assert!(handle_cli(&args(&["unknown"])).is_err());

    let dir = tempfile::tempdir()?;
    let tpl_path = dir.path().join("template.json");
    let entry = find_bundled_template("community-rule-change")?;
    fs::write(&tpl_path, entry.raw_json)?;
    let tpl_str = tpl_path.to_str().ok_or("UTF-8 path")?;

    assert!(handle_cli(&args(&["verify", tpl_str])).is_ok());
    assert!(handle_cli(&args(&["verify"])).is_err());
    assert!(handle_cli(&args(&["verify", "/nonexistent/template.json"])).is_err());

    let session_path = dir.path().join("session.json");
    let context_path = dir.path().join("context.json");
    fs::write(
        &session_path,
        serde_json::to_vec(&json!({
            "principal": { "entity_ids": [ACTOR_A] },
            "consents": [
                { "consent_ref": CONSENT_HIGH, "state": "granted", "export_permitted": true }
            ]
        }))?,
    )?;
    fs::write(
        &context_path,
        serde_json::to_vec(&json!({
            "governance_record_id": GOVERNANCE,
            "admitted_plugins": [
                { "plugin_id": "gateway-world-actions", "version": "0.1.0" },
                { "plugin_id": "society-area-a", "version": "0.1.0" },
                { "plugin_id": "society-area-b", "version": "0.1.0" },
                { "plugin_id": "society-area-c", "version": "0.1.0" }
            ],
            "world_bodies": [BODY_A]
        }))?,
    )?;
    let session_str = session_path.to_str().ok_or("UTF-8 session path")?;
    let context_str = context_path.to_str().ok_or("UTF-8 context path")?;

    assert!(handle_cli(&args(&[
        "bind",
        "civic-trust-misinformation",
        "--session",
        session_str,
        "--context",
        context_str,
        "--actor",
        ACTOR_A,
        "--consent",
        CONSENT_HIGH,
        "--world-body",
        BODY_A,
        "--require-export-consent",
        "--strict-single-consent",
    ]))
    .is_ok());
    assert!(handle_cli(&args(&["bind"])).is_err());
    assert!(handle_cli(&args(&["bind", "civic-trust-misinformation"])).is_err());
    assert!(handle_cli(&args(&["bind", "civic-trust-misinformation", "--session"])).is_err());
    assert!(handle_cli(&args(&[
        "bind",
        "civic-trust-misinformation",
        "--unknown-flag"
    ]))
    .is_err());
    Ok(())
}
