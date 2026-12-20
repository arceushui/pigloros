//! Signs conformance reports and evaluator releases, and generates the trust-policy fixtures.
//!
//! ```text
//! sign-conformance-report report --cnr1 F --subject F --profile F --fixture-bundle F
//!     --evaluator F --key F [--diagnostics-digest HEX] --out F
//! sign-conformance-report evaluator-release --evaluator F --protocol-digest HEX
//!     --protocol-version V --source-digest HEX --provenance-digest HEX --key F --out F
//! sign-conformance-report trust-policy --snapshot F --operator-key F --report-key F...
//!     --evaluator-key F... --policy-id ID --minimum-protocol-version V --valid-through TS --out F
//! sign-conformance-report draft-snapshot --out F
//! ```
//!
//! A key file holds one Ed25519 seed as 64 lowercase hex digits and an optional line end. The
//! output file must not exist. One line goes to stdout on success (exit 0): `signed <key id>`
//! for the two signing commands and `written <blake3 of the output>` for the others. A refusal
//! prints `refused: <reason>` to stderr (exit 1) and bad usage prints `usage: <reason>` to
//! stderr (exit 2). The keys in the repository under `fixtures/conformance/trust` are test
//! fixtures only and carry no authority.

use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::conformance_publication::{
    sign_evaluator_release_v1, EvaluatorReleaseV1, MAX_PUBLISHED_OBJECT_BYTES_V1,
};
use pos_conformance::{
    decode_hex_digest, draft_trust_policy_snapshot_bytes_v1, hex_digest,
    sign_report_attestation_v1, ConformanceTrustPolicyV1, ReportAttestationArtifactsV1,
    MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_core::{KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1};
use pos_crypto::dsse::key_id_v1;
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::public_key_from_verifying_key;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::process::ExitCode;

const SIGNER_NAME: &str = "conformance-signer";
const SIGNER_EPOCH: u64 = 1;
const SEED_FILE_BYTES: usize = 65;

enum Failure {
    Usage(String),
    Refused(String),
}

type Outcome = Result<String, Failure>;

fn main() -> ExitCode {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(line) => {
            drop(writeln!(std::io::stdout().lock(), "{line}"));
            ExitCode::SUCCESS
        }
        Err(Failure::Refused(message)) => {
            drop(writeln!(std::io::stderr().lock(), "refused: {message}"));
            ExitCode::from(1)
        }
        Err(Failure::Usage(message)) => {
            drop(writeln!(std::io::stderr().lock(), "usage: {message}"));
            ExitCode::from(2)
        }
    }
}

fn run(arguments: &[OsString]) -> Outcome {
    let Some(command) = arguments.first() else {
        return Err(usage("sign-conformance-report <command> [flags]"));
    };
    let rest = &arguments[1..];
    match command.to_str() {
        Some("report") => sign_report(&Flags::parse(
            rest,
            &[
                "cnr1",
                "subject",
                "profile",
                "fixture-bundle",
                "evaluator",
                "key",
                "diagnostics-digest",
                "out",
            ],
        )?),
        Some("evaluator-release") => sign_release(&Flags::parse(
            rest,
            &[
                "evaluator",
                "protocol-digest",
                "protocol-version",
                "source-digest",
                "provenance-digest",
                "key",
                "out",
            ],
        )?),
        Some("trust-policy") => trust_policy(&Flags::parse(
            rest,
            &[
                "snapshot",
                "operator-key",
                "report-key",
                "evaluator-key",
                "policy-id",
                "minimum-protocol-version",
                "valid-through",
                "out",
            ],
        )?),
        Some("draft-snapshot") => {
            let flags = Flags::parse(rest, &["out"])?;
            let snapshot = draft_trust_policy_snapshot_bytes_v1()
                .map_err(|error| Failure::Refused(error.to_string()))?;
            written(&flags, &snapshot)
        }
        _ => Err(usage("unknown command")),
    }
}

fn sign_report(flags: &Flags) -> Outcome {
    let cnr1 = flags.file("cnr1", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let subject = flags.file("subject", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let profile = flags.file("profile", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let fixture_bundle = flags.file("fixture-bundle", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let evaluator = flags.file("evaluator", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let diagnostics = flags
        .has("diagnostics-digest")
        .then(|| flags.hex("diagnostics-digest"))
        .transpose()?;
    let (mut registry, material, identity, key_id) =
        registered(&flags.seed("key")?, KeyRoleV1::ConformanceReportSigning)?;
    let envelope = sign_report_attestation_v1(
        &cnr1,
        ReportAttestationArtifactsV1 {
            subject_artifact: &subject,
            profile_cpf1: &profile,
            fixture_bundle: &fixture_bundle,
            evaluator_binary: &evaluator,
        },
        diagnostics,
        &mut registry,
        &material,
        identity,
    )
    .map_err(|error| Failure::Refused(error.to_string()))?;
    flags.create("out", &envelope)?;
    Ok(format!("signed {}", hex_digest(&key_id)))
}

fn sign_release(flags: &Flags) -> Outcome {
    let evaluator = flags.file("evaluator", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let release = EvaluatorReleaseV1 {
        protocol_digest: flags.hex("protocol-digest")?,
        protocol_version: flags.text("protocol-version")?,
        source_digest: flags.hex("source-digest")?,
        build_provenance_digest: flags.hex("provenance-digest")?,
    };
    let (mut registry, material, identity, key_id) =
        registered(&flags.seed("key")?, KeyRoleV1::ConformanceEvaluatorSigning)?;
    let envelope =
        sign_evaluator_release_v1(&evaluator, &release, &mut registry, &material, identity)
            .map_err(|error| Failure::Refused(error.to_string()))?;
    flags.create("out", &envelope)?;
    Ok(format!("signed {}", hex_digest(&key_id)))
}

fn trust_policy(flags: &Flags) -> Outcome {
    let snapshot = flags.file("snapshot", MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)?;
    let operator = flags.seed("operator-key")?;
    let mut policy = ConformanceTrustPolicyV1 {
        policy_id: flags.text("policy-id")?,
        epoch: 1,
        previous_policy_digest: None,
        trust_policy_snapshot_digest: *blake3::hash(&snapshot).as_bytes(),
        evaluator_release_roots: flags.roots("evaluator-key")?,
        report_signing_roots: flags.roots("report-key")?,
        revoked_key_ids: Vec::new(),
        revoked_evaluator_binary_digests: Vec::new(),
        revoked_report_digests: Vec::new(),
        minimum_evaluator_protocol_version: flags.text("minimum-protocol-version")?,
        offline_valid_through: flags.text("valid-through")?,
        operator_signature: [0; 64],
    };
    let message = policy
        .operator_signature_message_v1()
        .map_err(|error| Failure::Refused(error.to_string()))?;
    policy.operator_signature = SigningKey::from_bytes(&operator).sign(&message).to_bytes();
    let bytes = policy
        .to_canonical_cbor()
        .map_err(|error| Failure::Refused(error.to_string()))?;
    written(flags, &bytes)
}

fn written(flags: &Flags, bytes: &[u8]) -> Outcome {
    flags.create("out", bytes)?;
    Ok(format!(
        "written {}",
        hex_digest(blake3::hash(bytes).as_bytes())
    ))
}

type Registered = (
    KeyRegistryStateV1,
    SigningKeyMaterial,
    KeyIdentityV1,
    [u8; 32],
);

fn registered(seed: &[u8; 32], role: KeyRoleV1) -> Result<Registered, Failure> {
    let signing_key = SigningKey::from_bytes(seed);
    let public_key = public_key_from_verifying_key(&signing_key.verifying_key());
    let key_id = key_id_v1(&signing_key.verifying_key());
    let material = SigningKeyMaterial::new(signing_key);
    let identity = KeyIdentityV1::new(SIGNER_NAME, role, SIGNER_EPOCH);
    let mut registry = KeyRegistryStateV1::new();
    registry
        .register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(public_key),
        ))
        .map_err(|error| Failure::Refused(error.to_string()))?;
    Ok((registry, material, identity, key_id))
}

fn usage(message: &str) -> Failure {
    Failure::Usage(message.to_owned())
}

fn read(path: &OsStr, max_bytes: usize) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(max_bytes as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| {
            Failure::Refused(format!("cannot read {}: {error}", path.to_string_lossy()))
        })?;
    if bytes.len() > max_bytes {
        return Err(Failure::Refused(format!(
            "{} is larger than {max_bytes} bytes",
            path.to_string_lossy()
        )));
    }
    Ok(bytes)
}

/// The `--name value` pairs of a command line.
struct Flags(Vec<(String, OsString)>);

impl Flags {
    fn parse(arguments: &[OsString], allowed: &[&str]) -> Result<Self, Failure> {
        arguments
            .chunks(2)
            .map(|pair| -> Result<(String, OsString), Failure> {
                let name = pair[0]
                    .to_str()
                    .and_then(|name| name.strip_prefix("--"))
                    .filter(|name| allowed.contains(name))
                    .ok_or_else(|| usage("unknown flag"))?;
                let value = pair.get(1).ok_or_else(|| usage("a flag has no value"))?;
                Ok((name.to_owned(), value.clone()))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn all(&self, name: &str) -> Vec<&OsStr> {
        self.0
            .iter()
            .filter(|(flag, _)| flag == name)
            .map(|(_, value)| value.as_os_str())
            .collect()
    }

    fn has(&self, name: &str) -> bool {
        !self.all(name).is_empty()
    }

    fn one(&self, name: &str) -> Result<&OsStr, Failure> {
        match self.all(name).as_slice() {
            [value] => Ok(*value),
            _ => Err(Failure::Usage(format!("--{name} is required exactly once"))),
        }
    }

    fn file(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, Failure> {
        read(self.one(name)?, max_bytes)
    }

    fn text(&self, name: &str) -> Result<String, Failure> {
        self.one(name)?
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| Failure::Usage(format!("--{name} is not UTF-8")))
    }

    fn hex(&self, name: &str) -> Result<[u8; 32], Failure> {
        decode_hex_digest(&self.text(name)?)
            .ok_or_else(|| Failure::Usage(format!("--{name} is not 64 lowercase hex digits")))
    }

    fn seed(&self, name: &str) -> Result<[u8; 32], Failure> {
        seed_from_file(&read(self.one(name)?, SEED_FILE_BYTES)?)
            .ok_or_else(|| Failure::Usage(format!("--{name} is not a 64-digit hex seed file")))
    }

    /// The sorted public keys of every seed file given for `name`.
    fn roots(&self, name: &str) -> Result<Vec<[u8; 32]>, Failure> {
        let mut roots = self
            .all(name)
            .into_iter()
            .map(|path| {
                seed_from_file(&read(path, SEED_FILE_BYTES)?)
                    .map(|seed| SigningKey::from_bytes(&seed).verifying_key().to_bytes())
                    .ok_or_else(|| {
                        Failure::Usage(format!("--{name} is not a 64-digit hex seed file"))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        roots.sort_unstable();
        Ok(roots)
    }

    /// Write `bytes` to the new file named by the `name` flag.
    fn create(&self, name: &str, bytes: &[u8]) -> Result<(), Failure> {
        let path = self.one(name)?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(bytes))
            .map_err(|error| {
                Failure::Refused(format!("cannot write {}: {error}", path.to_string_lossy()))
            })
    }
}

fn seed_from_file(bytes: &[u8]) -> Option<[u8; 32]> {
    let text = std::str::from_utf8(bytes).ok()?;
    decode_hex_digest(text.strip_suffix('\n').unwrap_or(text))
}
