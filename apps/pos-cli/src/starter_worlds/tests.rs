use std::{collections::BTreeMap, error::Error, fs};

use pos_runtime::MAX_ROOM_DESCRIPTOR_BYTES_V1;
use serde_json::{json, Value as JsonValue};

use super::{
    bind::{
        bind_template, parse_strict_semver, AdmittedPlugin, BindOptions, GatewayBindingContext,
        SessionConsent,
    },
    cbor::{
        encode_canonical_cbor, parse_strict_json, template_body_digest, StrictJsonValue,
        MAX_JSON_DEPTH, MAX_SAFE_JSON_INT,
    },
    cli::MAX_CONTEXT_FILE_BYTES,
    draft_bundle::{
        build_validators_from_openapi, validate_draft_bundle, validate_draft_bundle_with,
        GATEWAY_OPENAPI_JSON,
    },
    find_bundled_template, handle_cli, list_gallery,
    template::{
        is_canonical_ulid, is_domain_key, is_hex64, parse_and_verify_template,
        MAX_OPTION_SPEC_TEMPLATES, MAX_REQUIRED_PLUGINS, MAX_TEMPLATE_BYTES,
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
const SESSION_LOCAL_EXAMPLE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/session-local.json");
const CONTEXT_LOCAL_EXAMPLE: &str =
    include_str!("../../../../contracts/gateway/v1/examples/authoring-context-local.json");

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

fn sample_gateway_snapshots() -> TestResult<(JsonValue, JsonValue)> {
    let mut session =
        serde_json::from_str::<JsonValue>(SESSION_LOCAL_EXAMPLE)?["response"]["body"].clone();
    session["consents"] = json!([
        {
            "consent_ref": CONSENT_HIGH,
            "state": "granted",
            "export_permitted": true
        }
    ]);
    let context =
        serde_json::from_str::<JsonValue>(CONTEXT_LOCAL_EXAMPLE)?["response"]["body"].clone();
    Ok((session, context))
}

fn hex_bytes(bytes: &[u8]) -> TestResult<String> {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}")?;
    }
    Ok(out)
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

fn assert_code<T>(result: Result<T, StarterWorldError>, expected: &str) {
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
        hex_bytes(&encoded)?,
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

    let mut ok_obj = String::from("0");
    for _ in 0..MAX_JSON_DEPTH {
        ok_obj = format!("{{\"a\":{ok_obj}}}");
    }
    assert!(parse_strict_json(ok_obj.as_bytes()).is_ok());
    let deep_obj = format!("{{\"a\":{ok_obj}}}");
    assert_code(
        parse_strict_json(deep_obj.as_bytes()),
        "json-depth-exceeded",
    );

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
fn template_validation_checks_identifiers_and_headers() -> TestResult {
    assert!(!is_domain_key(""));
    assert!(!is_domain_key("Upper"));
    assert!(!is_domain_key("bad!char"));
    assert!(is_domain_key(&"a".repeat(128)));
    assert!(!is_domain_key(&"a".repeat(129)));
    assert!(is_domain_key("society-area-a_1.0"));
    assert!(!is_hex64("short"));
    assert!(!is_hex64(&"A".repeat(64)));
    assert!(is_canonical_ulid(ACTOR_A));
    assert!(is_canonical_ulid("7ZZZZZZZZZZZZZZZZZZZZZZZZZ"));
    assert!(!is_canonical_ulid(""));
    assert!(!is_canonical_ulid("01JC0GATEWAYF1XTVREACT0R0"));
    assert!(!is_canonical_ulid("01JC0GATEWAYF1XTVREACT0R000"));
    assert!(!is_canonical_ulid("81JC0GATEWAYF1XTVREACT0R00"));
    assert!(!is_canonical_ulid("01JC0GATEWAYF1XTVREACT0R0I"));
    assert!(!is_canonical_ulid("01JC0GATEWAYF1XTVREACT0R0L"));
    assert!(!is_canonical_ulid("01JC0GATEWAYF1XTVREACT0R0O"));
    assert!(!is_canonical_ulid("01JC0GATEWAYF1XTVREACT0R0U"));
    assert!(!is_canonical_ulid("01jc0gatewayf1xtvreact0r00"));

    assert_code(parse_and_verify_template(b"{"), "invalid-json");
    assert_code(parse_and_verify_template(b"[]"), "invalid-template");
    assert_code(
        parse_and_verify_template(br#"{"header":{},"body":{},"extra":1}"#),
        "invalid-template",
    );
    assert_code(
        parse_and_verify_template(br#"{"header":{},"wrong":{}}"#),
        "invalid-template",
    );
    assert_code(
        parse_and_verify_template(br#"{"header":{},"body":[]}"#),
        "invalid-template",
    );

    let valid_entry = find_bundled_template("housing-zoning-reform")?;
    let body_base = &serde_json::from_str::<JsonValue>(valid_entry.raw_json)?["body"];
    assert!(parse_and_verify_template(&signed_template_bytes(body_base, "0-world")?).is_ok());
    assert!(parse_and_verify_template(&signed_template_bytes(body_base, &"a".repeat(64))?).is_ok());

    for bad_header in [json!([]), json!({"schema_version": 1})] {
        let mut clone: JsonValue = serde_json::from_str(valid_entry.raw_json)?;
        clone["header"] = bad_header;
        assert_code(
            parse_and_verify_template(&serde_json::to_vec(&clone)?),
            "invalid-template",
        );
    }

    for (field, bad_val, expected_code) in [
        ("schema_version", json!(2), "unsupported-template-version"),
        ("template_id", json!(123), "invalid-template"),
        ("template_id", json!(""), "invalid-template"),
        ("template_id", json!("BadId"), "invalid-template"),
        ("template_id", json!("-leading"), "invalid-template"),
        ("template_id", json!("bad_char"), "invalid-template"),
        ("template_id", json!("a".repeat(65)), "invalid-template"),
        ("source_kind", json!(123), "invalid-template"),
        ("source_kind", json!("nl-draft"), "invalid-template"),
        ("template_digest", json!(123), "invalid-template"),
        ("template_digest", json!("not-hex"), "invalid-template"),
        (
            "template_digest",
            json!("0".repeat(64)),
            "template-digest-mismatch",
        ),
    ] {
        let mut clone: JsonValue = serde_json::from_str(valid_entry.raw_json)?;
        clone["header"][field] = bad_val;
        assert_code(
            parse_and_verify_template(&serde_json::to_vec(&clone)?),
            expected_code,
        );
    }
    Ok(())
}

#[test]
fn template_validation_checks_body_bounds_and_ordering() -> TestResult {
    let valid_entry = find_bundled_template("housing-zoning-reform")?;
    let body_base = &serde_json::from_str::<JsonValue>(valid_entry.raw_json)?["body"];

    // Exact upper bounds: 32 required_plugins and 8 option_spec_templates pass.
    let mut exact_max = body_base.clone();
    exact_max["required_plugins"] = json!((0..MAX_REQUIRED_PLUGINS)
        .map(|idx| format!("p{idx:02}"))
        .collect::<Vec<_>>());
    exact_max["option_spec_templates"] = json!(vec![json!({}); MAX_OPTION_SPEC_TEMPLATES]);
    assert!(parse_and_verify_template(&signed_template_bytes(&exact_max, "exact-max")?).is_ok());

    let cases: Vec<(&str, JsonValue)> = vec![
        ("required_plugins", json!("gateway-world-actions")),
        ("required_plugins", json!([])),
        (
            "required_plugins",
            json!((0..=MAX_REQUIRED_PLUGINS)
                .map(|idx| format!("p{idx:02}"))
                .collect::<Vec<_>>()),
        ),
        ("required_plugins", json!([1])),
        ("required_plugins", json!(["BadPlugin"])),
        (
            "required_plugins",
            json!(["society-area-b", "society-area-a"]),
        ),
        (
            "required_plugins",
            json!(["society-area-a", "society-area-a"]),
        ),
        ("preference_template", json!([])),
        ("option_spec_templates", json!({})),
        ("option_spec_templates", json!([])),
        (
            "option_spec_templates",
            json!(vec![json!({}); MAX_OPTION_SPEC_TEMPLATES + 1]),
        ),
        ("option_spec_templates", json!(["not-an-object"])),
        ("scenario_room_template", json!([])),
    ];

    for (field, replacement) in cases {
        let mut body = body_base.clone();
        body[field] = replacement;
        assert_code(
            parse_and_verify_template(&signed_template_bytes(&body, "t1")?),
            "invalid-template",
        );
    }
    Ok(())
}

#[test]
fn gateway_context_validates_schemas_and_principal_identity() -> TestResult {
    let (session, context) = sample_gateway_snapshots()?;
    let session_bytes = serde_json::to_vec(&session)?;
    let context_bytes = serde_json::to_vec(&context)?;

    let parsed = GatewayBindingContext::from_gateway_json(&session_bytes, &context_bytes)?;
    assert_eq!(parsed.actor_entity_ids, vec![ACTOR_A]);
    assert_eq!(parsed.governance_record_id.as_deref(), Some(GOVERNANCE));
    assert_eq!(parsed.consents.len(), 1);
    assert_eq!(parsed.admitted_plugins.len(), 4);
    assert_eq!(parsed.world_bodies, vec![BODY_A]);

    assert_code(
        GatewayBindingContext::from_gateway_json(b"{", &context_bytes),
        "invalid-session-context",
    );
    assert_code(
        GatewayBindingContext::from_gateway_json(b"{}", &context_bytes),
        "invalid-session-context",
    );
    assert_code(
        GatewayBindingContext::from_gateway_json(&session_bytes, b"{"),
        "invalid-authoring-context",
    );
    assert_code(
        GatewayBindingContext::from_gateway_json(&session_bytes, b"{}"),
        "invalid-authoring-context",
    );

    let mut mismatched_session_principal = session;
    mismatched_session_principal["principal"]["principal_id"] = json!("01JC0GATEWAYW90PR1NC1PA1B2");
    assert_code(
        GatewayBindingContext::from_gateway_json(
            &serde_json::to_vec(&mismatched_session_principal)?,
            &context_bytes,
        ),
        "invalid-session-context",
    );

    let mut other_principal_context = context;
    other_principal_context["id"] = json!("01JC0GATEWAYW90PR1NC1PA1B2");
    assert_code(
        GatewayBindingContext::from_gateway_json(
            &session_bytes,
            &serde_json::to_vec(&other_principal_context)?,
        ),
        "principal-mismatch",
    );
    Ok(())
}

#[test]
fn bind_resolves_gallery_and_actor_governance_rules() -> TestResult {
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

    let entry = find_bundled_template("housing-zoning-reform")?;
    let mut dup_actor = sample_context();
    dup_actor.actor_entity_ids = vec![ACTOR_A.to_owned(), ACTOR_A.to_owned()];
    assert!(bind_template(&entry.template, &dup_actor, &BindOptions::default()).is_ok());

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

    let mut no_gov = sample_context();
    no_gov.governance_record_id = None;
    assert_code(
        bind_template(&entry.template, &no_gov, &BindOptions::default()),
        "missing-governance-record",
    );
    Ok(())
}

#[test]
fn parse_strict_semver_checks_boundaries() {
    assert!(parse_strict_semver("999999999.0.0").is_some());
    for bad in [
        "",
        "1",
        "1.2",
        ".1.0",
        "1..0",
        "1.0.",
        "01.0.0",
        "1000000000.0.0",
        "1.2.3.4",
        "1.a.0",
        "+1.0.0",
    ] {
        assert!(
            parse_strict_semver(bad).is_none(),
            "expected None for {bad}"
        );
    }
}

#[test]
fn bind_enforces_consent_rules() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;

    let mut dup_consent = sample_context();
    dup_consent.consents.push(SessionConsent {
        consent_ref: CONSENT_LOW.to_owned(),
        state: "granted".to_owned(),
        export_permitted: false,
    });
    assert!(bind_template(
        &entry.template,
        &dup_consent,
        &BindOptions {
            strict_single_consent: true,
            ..BindOptions::default()
        },
    )
    .is_ok());

    let mut bad_ulid_consent = sample_context();
    bad_ulid_consent.consents.push(SessionConsent {
        consent_ref: "01jc0gatewayw90c0nsent0002".to_owned(),
        state: "granted".to_owned(),
        export_permitted: true,
    });
    assert_code(
        bind_template(&entry.template, &bad_ulid_consent, &BindOptions::default()),
        "invalid-session-context",
    );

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
    Ok(())
}

#[test]
fn bind_enforces_semver_plugin_rules() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let mut semver_ctx = sample_context();
    for version in [
        "1.10.0", "1.2.0", "1.9.0", "01.99.0", "9.9", "9.9.9.9", "9.a.0",
    ] {
        semver_ctx.admitted_plugins.push(AdmittedPlugin {
            plugin_id: "society-area-a".to_owned(),
            version: version.to_owned(),
        });
    }
    let semver_bound = bind_template(&entry.template, &semver_ctx, &BindOptions::default())?;
    assert_eq!(
        semver_bound["scenario_room_draft"]["descriptor"]["plugins"][1]["version"],
        json!("1.10.0")
    );

    let mut missing_plugin = sample_context();
    missing_plugin
        .admitted_plugins
        .retain(|plugin| plugin.plugin_id != "society-area-c");
    assert_code(
        bind_template(&entry.template, &missing_plugin, &BindOptions::default()),
        "missing-required-plugin",
    );
    Ok(())
}

#[test]
fn bind_enforces_placeholder_and_policy_rules() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let raw_doc: JsonValue = serde_json::from_str(entry.raw_json)?;

    // Undeclared Plugin placeholder.
    let mut undeclared_body = raw_doc["body"].clone();
    undeclared_body["scenario_room_template"]["descriptor"]["plugins"][0]["version"] =
        json!("$ADMITTED_PLUGIN_VERSION:unlisted-plugin");
    let undeclared_tpl =
        parse_and_verify_template(&signed_template_bytes(&undeclared_body, "undeclared")?)?;
    assert_code(
        bind_template(&undeclared_tpl, &sample_context(), &BindOptions::default()),
        "undeclared-plugin-placeholder",
    );

    // Malformed $ADMITTED_PLUGIN_VERSION suffix and object-key placeholder fail as unknown-placeholder.
    for bad_token in [
        "$UNKNOWN_TOKEN",
        "$ADMITTED_PLUGIN_VERSION:",
        "$ADMITTED_PLUGIN_VERSION:BAD",
    ] {
        let mut unknown_body = raw_doc["body"].clone();
        unknown_body["option_spec_templates"][0]["options"][0]["label"] = json!(bad_token);
        let unknown_tpl =
            parse_and_verify_template(&signed_template_bytes(&unknown_body, "unknown-ph")?)?;
        assert_code(
            bind_template(&unknown_tpl, &sample_context(), &BindOptions::default()),
            "unknown-placeholder",
        );
    }

    let mut bad_key_body = raw_doc["body"].clone();
    bad_key_body["preference_template"]["$BAD_KEY"] = json!(1);
    let bad_key_tpl = parse_and_verify_template(&signed_template_bytes(&bad_key_body, "bad-key")?)?;
    assert_code(
        bind_template(&bad_key_tpl, &sample_context(), &BindOptions::default()),
        "unknown-placeholder",
    );

    // Hardcoded undeclared Plugin fails closed even if admitted by the host.
    let mut hardcoded_plugin_body = raw_doc["body"].clone();
    hardcoded_plugin_body["required_plugins"] =
        json!(["gateway-world-actions", "society-area-a", "society-area-b"]);
    hardcoded_plugin_body["scenario_room_template"]["descriptor"]["plugins"][3]["version"] =
        json!("0.1.0");
    let hardcoded_plugin_tpl =
        parse_and_verify_template(&signed_template_bytes(&hardcoded_plugin_body, "hard-plug")?)?;
    assert_code(
        bind_template(
            &hardcoded_plugin_tpl,
            &sample_context(),
            &BindOptions::default(),
        ),
        "undeclared-plugin-placeholder",
    );

    // Hardcoded non-export consent fails closed when require_export_permitted is set.
    let mut hardcoded_consent_body = raw_doc["body"].clone();
    hardcoded_consent_body["scenario_room_template"]["descriptor"]["privacy_export_ref"] =
        json!(CONSENT_LOW);
    let hardcoded_consent_tpl = parse_and_verify_template(&signed_template_bytes(
        &hardcoded_consent_body,
        "hard-cons",
    )?)?;
    assert_code(
        bind_template(
            &hardcoded_consent_tpl,
            &sample_context(),
            &BindOptions {
                require_export_permitted: true,
                ..BindOptions::default()
            },
        ),
        "missing-consent",
    );

    // Bound template failing DraftBundleV1 schema validation fails closed.
    let mut bad_schema_body = raw_doc["body"].clone();
    bad_schema_body["preference_template"]["schema_version"] = json!(2);
    let bad_schema_tpl =
        parse_and_verify_template(&signed_template_bytes(&bad_schema_body, "bad-schema")?)?;
    assert_code(
        bind_template(&bad_schema_tpl, &sample_context(), &BindOptions::default()),
        "schema-validation-failed",
    );
    Ok(())
}

#[test]
fn bind_enforces_world_body_rules() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let raw_doc: JsonValue = serde_json::from_str(entry.raw_json)?;

    // World body resolution: sole, empty, ambiguous, explicit valid, explicit invalid.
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
fn draft_bundle_validator_enforces_schema_provenance_and_bounds() -> TestResult {
    assert_code(build_validators_from_openapi("{"), "schema-init-failed");
    assert_code(build_validators_from_openapi("{}"), "schema-init-failed");
    assert_code(
        build_validators_from_openapi(r#"{"components":{"schemas":{"NoId":{}}}}"#),
        "schema-init-failed",
    );

    let mut missing_session: JsonValue = serde_json::from_str(GATEWAY_OPENAPI_JSON)?;
    missing_session["components"]["schemas"]
        .as_object_mut()
        .ok_or("schemas map")?
        .remove("Session");
    assert_code(
        build_validators_from_openapi(&serde_json::to_string(&missing_session)?),
        "schema-init-failed",
    );

    let mut missing_ctx: JsonValue = serde_json::from_str(GATEWAY_OPENAPI_JSON)?;
    missing_ctx["components"]["schemas"]
        .as_object_mut()
        .ok_or("schemas map")?
        .remove("AuthoringContext");
    assert_code(
        build_validators_from_openapi(&serde_json::to_string(&missing_ctx)?),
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

    let mut extra = base_bundle.clone();
    extra["unexpected"] = json!(true);
    assert_code(
        validate_draft_bundle(&extra, None),
        "schema-validation-failed",
    );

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

    // Exact 256 UTF-8 byte warning passes; 257-byte multi-byte warning fails.
    let mut exact_warn = base_bundle.clone();
    exact_warn["warnings"] = json!(["a".repeat(256)]);
    assert!(validate_draft_bundle(&exact_warn, None).is_ok());

    let mut over_warn = base_bundle.clone();
    over_warn["warnings"] = json!([format!("{}a", "\u{1F600}".repeat(64))]);
    assert_code(
        validate_draft_bundle(&over_warn, None),
        "schema-validation-failed",
    );

    let mut zero_policy = base_bundle.clone();
    zero_policy["scenario_room_draft"]["descriptor"]["intervention_policy"] = json!(0);
    assert!(validate_draft_bundle(&zero_policy, None).is_ok());

    for bad_bits in [2, 3] {
        let mut bad_policy = base_bundle.clone();
        bad_policy["scenario_room_draft"]["descriptor"]["intervention_policy"] = json!(bad_bits);
        assert_code(
            validate_draft_bundle(&bad_policy, None),
            "schema-validation-failed",
        );
    }
    Ok(())
}

#[test]
fn draft_bundle_validator_enforces_exact_descriptor_byte_limit() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let ctx = sample_context();
    let mut bundle = bind_template(&entry.template, &ctx, &BindOptions::default())?;

    let wire_len = |candidate: &JsonValue| -> TestResult<usize> {
        const ZERO_DIGEST: &str =
            "0000000000000000000000000000000000000000000000000000000000000000";
        let mut wire = candidate["scenario_room_draft"]["descriptor"].clone();
        wire["room_id"] = json!("00000000000000000000000000");
        wire["revision"] = json!(1);
        wire["correlation_id"] = json!("00000000000000000000000000000000");
        wire["plugin_composition_hash"] = json!(ZERO_DIGEST);
        wire["rule_set_hash"] = json!(ZERO_DIGEST);
        wire["descriptor_hash"] = json!(ZERO_DIGEST);
        Ok(serde_json::to_string(&wire)?.len())
    };

    // Each padded rule adds 90 bytes (`28` prefix + `31` filler + `31` JSON), so stopping at
    // `remaining <= 150` leaves `remaining` in `[61, 150]` and `pad_len` in `[4, 93]`.
    let mut idx = 0_usize;
    while MAX_ROOM_DESCRIPTOR_BYTES_V1.saturating_sub(wire_len(&bundle)?) > 150 {
        let rule_id = format!("gateway-world-actions.pad{idx:02}.{}", "a".repeat(31));
        bundle["scenario_room_draft"]["descriptor"]["rules"]
            .as_array_mut()
            .ok_or("rules array")?
            .push(json!({"rule_id": rule_id, "value_micro": 0}));
        idx += 1;
    }

    let remaining = MAX_ROOM_DESCRIPTOR_BYTES_V1 - wire_len(&bundle)?;
    // Adding `{"rule_id":"gateway-world-actions.fin.","value_micro":0}` adds 57 bytes plus padding.
    let prefix = "gateway-world-actions.fin.";
    let overhead = ",{\"rule_id\":\"\",\"value_micro\":0}".len() + prefix.len();
    let pad_len = remaining - overhead;
    let exact_rule = format!("{prefix}{}", "b".repeat(pad_len));
    bundle["scenario_room_draft"]["descriptor"]["rules"]
        .as_array_mut()
        .ok_or("rules array")?
        .push(json!({"rule_id": exact_rule, "value_micro": 0}));
    assert_eq!(wire_len(&bundle)?, MAX_ROOM_DESCRIPTOR_BYTES_V1);
    assert!(validate_draft_bundle(&bundle, None).is_ok());

    let mut over = bundle;
    if let Some(last) = over["scenario_room_draft"]["descriptor"]["rules"]
        .as_array_mut()
        .and_then(|rules| rules.last_mut())
    {
        let extended = format!("{}c", last["rule_id"].as_str().unwrap_or_default());
        last["rule_id"] = json!(extended);
    }
    assert_eq!(wire_len(&over)?, MAX_ROOM_DESCRIPTOR_BYTES_V1 + 1);
    assert_code(
        validate_draft_bundle(&over, None),
        "schema-validation-failed",
    );
    Ok(())
}

#[test]
fn draft_bundle_validator_enforces_admission_and_context_invariants() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let ctx = sample_context();
    let base_bundle = bind_template(&entry.template, &ctx, &BindOptions::default())?;

    // Exact 128 UTF-8 byte label passes; 132-byte multi-byte label (33 chars <= 128) fails.
    let mut exact_label = base_bundle.clone();
    exact_label["option_spec_drafts"][0]["options"][0]["label"] = json!("a".repeat(128));
    assert!(validate_draft_bundle(&exact_label, None).is_ok());

    let mut over_label = base_bundle.clone();
    over_label["option_spec_drafts"][0]["options"][0]["label"] = json!("\u{1F600}".repeat(33));
    assert_code(
        validate_draft_bundle(&over_label, None),
        "schema-validation-failed",
    );

    // Duplicate preference dimension and duplicate option key.
    let mut dup_dim = base_bundle.clone();
    let first_weight = dup_dim["preference_draft"]["weights"][0].clone();
    dup_dim["preference_draft"]["weights"]
        .as_array_mut()
        .ok_or("weights")?
        .push(first_weight);
    assert_code(
        validate_draft_bundle(&dup_dim, None),
        "schema-validation-failed",
    );

    let mut dup_opt = base_bundle.clone();
    let first_opt = dup_opt["option_spec_drafts"][0]["options"][0].clone();
    dup_opt["option_spec_drafts"][0]["options"]
        .as_array_mut()
        .ok_or("options")?
        .push(first_opt);
    assert_code(
        validate_draft_bundle(&dup_opt, None),
        "schema-validation-failed",
    );

    // Plugin ID with dot, duplicate Plugin ID, non-strict SemVer, duplicate rule, unknown rule owner.
    let mut dot_plugin = base_bundle.clone();
    dot_plugin["scenario_room_draft"]["descriptor"]["plugins"][0]["plugin_id"] =
        json!("gateway.world.actions");
    assert_code(
        validate_draft_bundle(&dot_plugin, None),
        "schema-validation-failed",
    );

    let mut dup_plugin = base_bundle.clone();
    let first_plugin = dup_plugin["scenario_room_draft"]["descriptor"]["plugins"][0].clone();
    dup_plugin["scenario_room_draft"]["descriptor"]["plugins"]
        .as_array_mut()
        .ok_or("plugins")?
        .push(first_plugin);
    assert_code(
        validate_draft_bundle(&dup_plugin, None),
        "schema-validation-failed",
    );

    let mut leading_zero_ver = base_bundle.clone();
    leading_zero_ver["scenario_room_draft"]["descriptor"]["plugins"][0]["version"] =
        json!("01.0.0");
    assert_code(
        validate_draft_bundle(&leading_zero_ver, None),
        "schema-validation-failed",
    );

    let mut dup_rule = base_bundle.clone();
    let first_rule = dup_rule["scenario_room_draft"]["descriptor"]["rules"][0].clone();
    dup_rule["scenario_room_draft"]["descriptor"]["rules"]
        .as_array_mut()
        .ok_or("rules")?
        .push(first_rule);
    assert_code(
        validate_draft_bundle(&dup_rule, None),
        "schema-validation-failed",
    );

    let mut orphan_rule = base_bundle;
    orphan_rule["scenario_room_draft"]["descriptor"]["rules"][0]["rule_id"] =
        json!("unlisted-plugin.param");
    assert_code(
        validate_draft_bundle(&orphan_rule, None),
        "schema-validation-failed",
    );
    Ok(())
}

#[test]
fn draft_bundle_validator_enforces_participant_and_condition_invariants() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let ctx = sample_context();
    let base_bundle = bind_template(&entry.template, &ctx, &BindOptions::default())?;

    // Duplicate participant, unknown condition entity, duplicate condition pair.
    let mut dup_part = base_bundle.clone();
    let first_part = dup_part["scenario_room_draft"]["descriptor"]["participants"][0].clone();
    dup_part["scenario_room_draft"]["descriptor"]["participants"]
        .as_array_mut()
        .ok_or("participants")?
        .push(first_part);
    assert_code(
        validate_draft_bundle(&dup_part, None),
        "schema-validation-failed",
    );

    let mut orphan_cond = base_bundle.clone();
    orphan_cond["scenario_room_draft"]["descriptor"]["initial_conditions"][0]["entity_id"] =
        json!(ACTOR_B);
    assert_code(
        validate_draft_bundle(&orphan_cond, None),
        "schema-validation-failed",
    );

    let mut dup_cond = base_bundle;
    let first_cond = dup_cond["scenario_room_draft"]["descriptor"]["initial_conditions"][0].clone();
    dup_cond["scenario_room_draft"]["descriptor"]["initial_conditions"]
        .as_array_mut()
        .ok_or("conditions")?
        .push(first_cond);
    assert_code(
        validate_draft_bundle(&dup_cond, None),
        "schema-validation-failed",
    );
    Ok(())
}

#[test]
fn draft_bundle_validator_enforces_context_invariants() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let ctx = sample_context();
    let base_bundle = bind_template(&entry.template, &ctx, &BindOptions::default())?;

    // Context semantic rejections.
    let mut bad_plugin_ctx = ctx.clone();
    bad_plugin_ctx.admitted_plugins.pop();
    bad_plugin_ctx.admitted_plugins.push(AdmittedPlugin {
        plugin_id: "society-area-c".to_owned(),
        version: "01.0.0".to_owned(),
    });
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
fn cli_handles_list_show_and_verify() -> TestResult {
    let args = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    assert!(handle_cli(&args(&["list"])).is_ok());
    assert!(handle_cli(&args(&["list", "--json"])).is_ok());
    assert!(handle_cli(&args(&["list", "--bogus"])).is_err());
    assert!(handle_cli(&args(&["show", "housing-zoning-reform"])).is_ok());
    assert!(handle_cli(&args(&["show", "no-such-world"])).is_err());
    assert!(handle_cli(&args(&["show"])).is_err());
    assert!(handle_cli(&args(&["unknown"])).is_err());

    let dir = tempfile::tempdir()?;
    let dir_str = dir.path().to_str().ok_or("UTF-8 dir path")?;
    let tpl_path = dir.path().join("template.json");
    let entry = find_bundled_template("community-rule-change")?;
    fs::write(&tpl_path, entry.raw_json)?;
    let tpl_str = tpl_path.to_str().ok_or("UTF-8 path")?;

    // Exact MAX_TEMPLATE_BYTES file passes through read_bounded_file; +1 byte fails closed.
    let exact_tpl = dir.path().join("exact.json");
    let mut exact_bytes = entry.raw_json.as_bytes().to_vec();
    exact_bytes.resize(MAX_TEMPLATE_BYTES, b' ');
    fs::write(&exact_tpl, &exact_bytes)?;
    let exact_tpl_str = exact_tpl.to_str().ok_or("UTF-8 exact path")?;

    let oversized_tpl = dir.path().join("oversized.json");
    exact_bytes.push(b' ');
    fs::write(&oversized_tpl, &exact_bytes)?;
    let oversized_tpl_str = oversized_tpl.to_str().ok_or("UTF-8 oversized path")?;

    let invalid_tpl = dir.path().join("invalid.json");
    fs::write(&invalid_tpl, b"{}")?;
    let invalid_tpl_str = invalid_tpl.to_str().ok_or("UTF-8 invalid path")?;

    assert!(handle_cli(&args(&["verify", tpl_str])).is_ok());
    assert!(handle_cli(&args(&["verify", exact_tpl_str])).is_ok());
    assert!(handle_cli(&args(&["verify"])).is_err());
    assert!(handle_cli(&args(&["verify", "/nonexistent/template.json"])).is_err());
    assert!(handle_cli(&args(&["verify", dir_str])).is_err());
    assert!(handle_cli(&args(&["verify", invalid_tpl_str])).is_err());
    let over_err = handle_cli(&args(&["verify", oversized_tpl_str])).err();
    assert!(over_err
        .as_ref()
        .is_some_and(|err| err.to_string().contains("template-too-large")));
    Ok(())
}

#[test]
fn cli_handles_bind_flags() -> TestResult {
    let args = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let dir = tempfile::tempdir()?;
    let (session, context) = sample_gateway_snapshots()?;
    let session_path = dir.path().join("session.json");
    let context_path = dir.path().join("context.json");
    fs::write(&session_path, serde_json::to_vec(&session)?)?;
    fs::write(&context_path, serde_json::to_vec(&context)?)?;
    let s = session_path.to_str().ok_or("UTF-8 session path")?;
    let c = context_path.to_str().ok_or("UTF-8 context path")?;

    assert!(handle_cli(&args(&[
        "bind",
        "civic-trust-misinformation",
        "--session",
        s,
        "--context",
        c,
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

    for bad_usage in [
        vec!["bind"],
        vec!["bind", "civic-trust-misinformation"],
        vec!["bind", "civic-trust-misinformation", "--session", s],
        vec!["bind", "civic-trust-misinformation", "--context", c],
        vec!["bind", "civic-trust-misinformation", "--session"],
        vec!["bind", "civic-trust-misinformation", "--context"],
        vec!["bind", "civic-trust-misinformation", "--actor"],
        vec!["bind", "civic-trust-misinformation", "--consent"],
        vec!["bind", "civic-trust-misinformation", "--world-body"],
        vec!["bind", "civic-trust-misinformation", "--unknown-flag"],
    ] {
        assert!(
            handle_cli(&args(&bad_usage)).is_err(),
            "expected err for {bad_usage:?}"
        );
    }
    Ok(())
}

#[test]
fn cli_enforces_exact_context_file_byte_limit() -> TestResult {
    let args = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let dir = tempfile::tempdir()?;
    let (session, context) = sample_gateway_snapshots()?;

    let session_path = dir.path().join("session.json");
    let context_path = dir.path().join("context.json");
    let exact_session_path = dir.path().join("exact-session.json");
    let exact_context_path = dir.path().join("exact-context.json");
    let huge_session_path = dir.path().join("huge-session.json");
    let huge_context_path = dir.path().join("huge-context.json");

    let mut exact_session_bytes = serde_json::to_vec(&session)?;
    exact_session_bytes.resize(MAX_CONTEXT_FILE_BYTES, b' ');
    let mut exact_context_bytes = serde_json::to_vec(&context)?;
    exact_context_bytes.resize(MAX_CONTEXT_FILE_BYTES, b' ');
    let mut huge_session_bytes = exact_session_bytes.clone();
    huge_session_bytes.push(b' ');
    let mut huge_context_bytes = exact_context_bytes.clone();
    huge_context_bytes.push(b' ');

    fs::write(&session_path, serde_json::to_vec(&session)?)?;
    fs::write(&context_path, serde_json::to_vec(&context)?)?;
    fs::write(&exact_session_path, exact_session_bytes)?;
    fs::write(&exact_context_path, exact_context_bytes)?;
    fs::write(&huge_session_path, huge_session_bytes)?;
    fs::write(&huge_context_path, huge_context_bytes)?;
    let s = session_path.to_str().ok_or("UTF-8 session path")?;
    let c = context_path.to_str().ok_or("UTF-8 context path")?;
    let exact_s = exact_session_path
        .to_str()
        .ok_or("UTF-8 exact session path")?;
    let exact_c = exact_context_path
        .to_str()
        .ok_or("UTF-8 exact context path")?;
    let huge_s = huge_session_path
        .to_str()
        .ok_or("UTF-8 huge session path")?;
    let huge_c = huge_context_path
        .to_str()
        .ok_or("UTF-8 huge context path")?;

    handle_cli(&args(&[
        "bind",
        "civic-trust-misinformation",
        "--session",
        exact_s,
        "--context",
        exact_c,
    ]))?;

    for (sess, ctx_file) in [(huge_s, c), (s, huge_c)] {
        let Err(err) = handle_cli(&args(&[
            "bind",
            "civic-trust-misinformation",
            "--session",
            sess,
            "--context",
            ctx_file,
        ])) else {
            return Err("oversized snapshot must fail".into());
        };
        assert!(
            err.to_string().contains("context-too-large"),
            "expected context-too-large for ({sess}, {ctx_file}), got {err}"
        );
    }
    Ok(())
}

#[test]
fn cli_rejects_invalid_bind_inputs() -> TestResult {
    let args = |slice: &[&str]| slice.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let dir = tempfile::tempdir()?;

    let (session, context) = sample_gateway_snapshots()?;
    let session_path = dir.path().join("session.json");
    let context_path = dir.path().join("context.json");
    let bad_json_path = dir.path().join("bad.json");
    let no_gov_path = dir.path().join("no-gov-ctx.json");
    let mut no_gov_ctx = context.clone();
    no_gov_ctx["governance_record_id"] = JsonValue::Null;

    fs::write(&session_path, serde_json::to_vec(&session)?)?;
    fs::write(&context_path, serde_json::to_vec(&context)?)?;
    fs::write(&bad_json_path, b"{")?;
    fs::write(&no_gov_path, serde_json::to_vec(&no_gov_ctx)?)?;
    let s = session_path.to_str().ok_or("UTF-8 session path")?;
    let c = context_path.to_str().ok_or("UTF-8 context path")?;
    let bad = bad_json_path.to_str().ok_or("UTF-8 bad path")?;
    let no_gov = no_gov_path.to_str().ok_or("UTF-8 no-gov path")?;

    for (tpl, sess, ctx_file) in [
        ("no-such-world", s, c),
        ("civic-trust-misinformation", "/nonexistent/s", c),
        ("civic-trust-misinformation", s, "/nonexistent/c"),
        ("civic-trust-misinformation", bad, c),
        ("civic-trust-misinformation", s, no_gov),
    ] {
        assert!(
            handle_cli(&args(&[
                "bind",
                tpl,
                "--session",
                sess,
                "--context",
                ctx_file
            ]))
            .is_err(),
            "expected err for ({tpl}, {sess}, {ctx_file})"
        );
    }
    Ok(())
}

#[test]
fn draft_bundle_validator_checks_collection_and_revocation_bounds() -> TestResult {
    let entry = find_bundled_template("housing-zoning-reform")?;
    let ctx = sample_context();
    let base_bundle = bind_template(&entry.template, &ctx, &BindOptions::default())?;

    let mut max_warnings = base_bundle.clone();
    max_warnings["warnings"] = json!(vec!["w"; 16]);
    assert!(validate_draft_bundle(&max_warnings, None).is_ok());

    let mut over_warnings = base_bundle.clone();
    over_warnings["warnings"] = json!(vec!["w"; 17]);
    assert_code(
        validate_draft_bundle(&over_warnings, None),
        "schema-validation-failed",
    );

    let mut empty_options = base_bundle.clone();
    empty_options["option_spec_drafts"] = json!([]);
    assert_code(
        validate_draft_bundle(&empty_options, None),
        "schema-validation-failed",
    );

    let template_option = base_bundle["option_spec_drafts"][0].clone();

    let mut max_options = base_bundle.clone();
    max_options["option_spec_drafts"] = JsonValue::Array(vec![template_option.clone(); 8]);
    assert!(validate_draft_bundle(&max_options, None).is_ok());

    let mut over_options = base_bundle.clone();
    over_options["option_spec_drafts"] = JsonValue::Array(vec![template_option; 9]);
    assert_code(
        validate_draft_bundle(&over_options, None),
        "schema-validation-failed",
    );

    let mut unlisted_consent = base_bundle.clone();
    unlisted_consent["scenario_room_draft"]["descriptor"]["privacy_export_ref"] =
        json!(CONSENT_HIGH);
    assert_code(
        validate_draft_bundle(&unlisted_consent, Some(&ctx)),
        "schema-validation-failed",
    );

    let mut revoked_conflict = ctx;
    revoked_conflict.consents.push(SessionConsent {
        consent_ref: CONSENT_LOW.to_owned(),
        state: "revoked".to_owned(),
        export_permitted: true,
    });
    assert_code(
        bind_template(&entry.template, &revoked_conflict, &BindOptions::default()),
        "missing-consent",
    );
    assert_code(
        validate_draft_bundle(&base_bundle, Some(&revoked_conflict)),
        "schema-validation-failed",
    );
    Ok(())
}
