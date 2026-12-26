//! Signs conformance reports and evaluator releases, and builds keys and trust records.
//!
//! ```text
//! sign-conformance-report report --cnr1 F --subject F --profile F --fixture-bundle F
//!     --evaluator F --key F [--diagnostics-digest HEX] --out F
//! sign-conformance-report evaluator-release --evaluator F --protocol-digest HEX
//!     --protocol-version V --source-digest HEX --provenance-digest HEX --key F --out F
//! sign-conformance-report trust-policy --snapshot F --operator-key F [--report-key HEX...]
//!     [--evaluator-key HEX...] [--history-key HEX...] [--trap-key HEX...] [--ni-evidence-key HEX...]
//!     [--previous F --previous-snapshot F] [--revoked-key-id HEX...] [--revoked-evaluator HEX...]
//!     [--revoked-report HEX...] [--revoked-checkpoint HEX...] [--revocations-dir DIR]
//!     [--next-operator-key HEX] --policy-id ID --minimum-protocol-version V --valid-through TS
//!     --out F
//! sign-conformance-report draft-snapshot --out F
//! sign-conformance-report trust-snapshot --operator-key F --policy-id ID --epoch N
//!     [--bundle-root erasure-bundle/NAME=HEX...] [--revoked-key-id ID...]
//!     [--revoked-artifact HEX...] --valid-through TS
//!     [--previous F [--previous-operator-key HEX]] --out F
//! sign-conformance-report generate-key --out F
//! sign-conformance-report public-key --key F
//! sign-conformance-report sign-erasure-bundle --bundle F --key F --out F
//! ```
//!
//! `generate-key` writes a new key file: a passphrase-encrypted PKCS#8 PEM, `ENCRYPTED PRIVATE
//! KEY`, that on Unix only its owner may read or write, and is refused where that cannot be
//! ensured. It asks for the new passphrase twice. Every other command that takes a key file asks
//! for its passphrase once. A passphrase is read from the terminal without echo and from nowhere
//! else: no flag and no environment variable holds one. A key file is refused when it is larger
//! than 4096 bytes, lacks its `public-key <hex>` line or asks for another key derivation than
//! scrypt within the bounds of this tool.
//!
//! A key file may instead hold one Ed25519 seed as 64 lowercase hex digits and an optional final
//! `\n`, as the test fixtures do; any other content that is not a PEM is a usage error.
//! `sign-erasure-bundle` takes an encrypted key file only. Before it asks for the passphrase it
//! shows on stderr the `issued_by`, `signer_key_id`, store identity and expiry of the ELB1 it would
//! sign.
//!
//! The root keys of `trust-policy` are public keys given as 64 lowercase hex digits; a role the
//! chain does not use has none. A flag value may not start with `--`. The output file must not
//! exist: it is written to a unique `.sign-conformance.<pid>.<nanos>.tmp` beside it, synced and
//! linked into place, so a failed write leaves nothing; an existing temporary file is never
//! touched.
//!
//! `trust-snapshot` builds a TPS1 record whose trust roots are the operator key and the
//! `erasure-bundle/` roots, one for each `--bundle-root` and each the previous record holds. No
//! two roots hold one key, and a root of the previous record keeps its key. Its
//! `--revoked-key-id` is `ckr1-` and the 64 lowercase hex digits of the key id,
//! `erasure-signer/` and those of the public key of an ELB1 signer, or `erasure-bundle/NAME`,
//! which revokes that bundle root: the Local erasure loader then refuses every bundle the root
//! signed. A newly given `erasure-bundle/NAME` must be a root of the `--previous` record, so that
//! a mistyped name revokes nothing silently. The root itself stays in the record, and no
//! `--bundle-root` may name a revoked key id. Without `--previous` its epoch is 1 and its minimum versions are those
//! of the Draft snapshot.
//!
//! A record with an `erasure-bundle/` root is for a deployment host. A CTP1 binds only a record
//! with a single trust root, so `trust-policy --snapshot` refuses it.
//!
//! `trust-snapshot --previous` names the TPS1 record before. That record must have one trust root
//! outside `erasure-bundle/`, its operator root, whose key signs it, be epoch 1 exactly when it
//! names no predecessor, and its operator root must be the operator key, or
//! `--previous-operator-key` after a key change. The new record has the same policy id, a later
//! epoch and every revocation of the previous one. Minimum versions are matched by artifact kind
//! and compared by semantic version precedence: the new record keeps every one of the previous
//! record, takes the Draft snapshot's where that has higher precedence (at equal precedence the
//! previous string stays) and adds the kinds only the Draft snapshot has.
//!
//! `--previous-operator-key` is the operator's own statement: only the CTP1 chain authenticates a
//! key change. The snapshot bound by the policy epoch that hands the key over still has the old key
//! as its root, so the flag is first used for the snapshot bound by the epoch after it.
//!
//! One line goes to stdout on success (exit 0): `signed <key id>` for the two signing commands,
//! `public-key <hex>` for `generate-key` and `public-key`, `signed <issued_by> <hex of the public
//! key>` for `sign-erasure-bundle`, and `written <blake3 of the output>`
//! for the others. If that write fails the output file
//! stays and the exit is 1 with a stderr diagnostic. A refusal prints `refused: <reason>` to
//! stderr (exit 1) and bad usage prints `usage: <reason>` to stderr (exit 2); every flag, key
//! file and hex or text value is checked before any input file is read, except that the bounds of a
//! record's own fields are refusals made when the record is built, that `--revocations-dir` is
//! required only once `--previous` is known to need it, and that `sign-erasure-bundle` reads
//! `--bundle` before its key file, to show what it would sign. `--previous` of
//! `trust-policy` names the CTP1 record of the epoch before: the new record follows it and keeps
//! its revocations. It needs `--previous-snapshot`, the TPS1 record that CTP1 record binds:
//! `--snapshot` is that record or a successor of it, and `--minimum-protocol-version` is not
//! lower than that of the previous record. `--snapshot` must have one trust root, whose key signs
//! it, and be epoch 1 exactly when it names no predecessor.
//! `--revocations-dir` holds one `<node digest>.csn1` file per revocation-set node, and the new
//! nodes are written into it. The operator key must be the one the previous record hands over to,
//! or else the one that signed it. The keys in the
//! repository under `fixtures/conformance/trust` are test fixtures only and carry no authority.

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use pos_conformance::conformance_publication::{
    sign_evaluator_release_v1, EvaluatorReleaseV1, MAX_PUBLISHED_OBJECT_BYTES_V1,
};
#[cfg(feature = "draft-fixtures")]
use pos_conformance::draft_trust_policy_snapshot_bytes_v1;
use pos_conformance::{
    check_minimum_protocol_v1, check_trust_snapshot_successor_v1, conformance_revocation_key_v1,
    conformance_revoked_key_id_v1, decode_hex_digest, encrypted_key_file_v1, hex_digest,
    new_passphrase_v1, open_key_file_v1, parse_offline_valid_through_v1, sign_erasure_bundle_v1,
    sign_report_attestation_v1, trust_snapshot_host_operator_root_v1,
    trust_snapshot_single_root_v1, ConformanceManifestKindV1, ConformanceManifestTrieV1,
    ConformanceProfileV1, ConformanceReportV1, ConformanceRevocationKindV1,
    ConformanceTrustPolicyV1, ManifestNodeSourceV1, MinimumArtifactVersionV1, OwnerKeyErrorV1,
    ReportAttestationArtifactsV1, ReportAttestationErrorV1, TrustPolicyRootV1,
    TrustPolicySnapshotV1, MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1, MAX_KEY_FILE_BYTES_V1,
    MAX_STORE_MANIFEST_NODE_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_core::{
    local_erasure_signer_key_id_v1, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1,
    KeyRoleV1, LocalErasureBundleV1, ERASURE_BUNDLE_ROOT_PREFIX_V1, ERASURE_SIGNER_KEY_PREFIX_V1,
};
use pos_crypto::dsse::key_id_v1;
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::public_key_from_verifying_key;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const SIGNER_NAME: &str = "conformance-signer";
const SIGNER_EPOCH: u64 = 1;
/// The size bound of an ELB1 record.
const ERASURE_BUNDLE_BYTES: usize = 64 * 1024;
/// One byte more than a key file may hold, so that an oversized one shows.
const KEY_FILE_READ_BYTES: usize = MAX_KEY_FILE_BYTES_V1 + 1;
/// The start of a PEM boundary, which no seed file holds.
const PEM_MARK: &[u8] = b"-----BEGIN ";
/// The role of the operator key, and its key id as the trust root of a snapshot.
const OPERATOR_ROLE: &str = "deployment-operator";
const SHARED_FILE_MODE: u32 = 0o666;
const SECRET_FILE_MODE: u32 = 0o600;

enum Failure {
    Usage(String),
    Refused(String),
}

type Outcome = Result<String, Failure>;

fn main() -> ExitCode {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(line) => match writeln!(std::io::stdout().lock(), "{line}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                drop(writeln!(
                    std::io::stderr().lock(),
                    "refused: cannot write the result to stdout: {error}"
                ));
                ExitCode::from(1)
            }
        },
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
                "history-key",
                "trap-key",
                "ni-evidence-key",
                "previous",
                "previous-snapshot",
                "revoked-key-id",
                "revoked-evaluator",
                "revoked-report",
                "revoked-checkpoint",
                "revocations-dir",
                "next-operator-key",
                "policy-id",
                "minimum-protocol-version",
                "valid-through",
                "out",
            ],
        )?),
        #[cfg(feature = "draft-fixtures")]
        Some("draft-snapshot") => draft_snapshot(&Flags::parse(rest, &["out"])?),
        Some("trust-snapshot") => trust_snapshot(&Flags::parse(
            rest,
            &[
                "operator-key",
                "policy-id",
                "epoch",
                "bundle-root",
                "revoked-key-id",
                "revoked-artifact",
                "valid-through",
                "previous",
                "previous-operator-key",
                "out",
            ],
        )?),
        _ => key_command(command, rest),
    }
}

/// The commands on key files and on the ELB1 records signed with them.
fn key_command(command: &OsStr, rest: &[OsString]) -> Outcome {
    match command.to_str() {
        Some("generate-key") => generate_key(&Flags::parse(rest, &["out"])?),
        Some("public-key") => public_key(&Flags::parse(rest, &["key"])?),
        Some("sign-erasure-bundle") => {
            sign_erasure_bundle(&Flags::parse(rest, &["bundle", "key", "out"])?)
        }
        _ => Err(usage("unknown command")),
    }
}

#[cfg(feature = "draft-fixtures")]
fn draft_snapshot(flags: &Flags) -> Outcome {
    flags.require(&["out"])?;
    draft_trust_policy_snapshot_bytes_v1()
        .map_err(refuse)
        .and_then(|snapshot| written(flags, &snapshot))
}

fn sign_report(flags: &Flags) -> Outcome {
    flags.require(&[
        "cnr1",
        "subject",
        "profile",
        "fixture-bundle",
        "evaluator",
        "key",
        "out",
    ])?;
    let diagnostics = flags
        .has("diagnostics-digest")
        .then(|| flags.hex("diagnostics-digest"))
        .transpose()?;
    let key = flags.signing_key("key")?;
    let cnr1 = flags.file("cnr1", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let subject = flags.file("subject", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let profile = flags.file("profile", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let fixture_bundle = flags.file("fixture-bundle", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let evaluator = flags.file("evaluator", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    check_subjects(&cnr1, &subject, &profile, &fixture_bundle, &evaluator)?;
    registered(key, KeyRoleV1::ConformanceReportSigning).and_then(
        |(mut registry, material, identity, key_id)| {
            sign_report_attestation_v1(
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
            .map_err(refuse)
            .and_then(|envelope| flags.create("out", &envelope))
            .map(|()| format!("signed {}", hex_digest(&key_id)))
        },
    )
}

fn check_subjects(
    cnr1: &[u8],
    subject: &[u8],
    profile: &[u8],
    fixture_bundle: &[u8],
    evaluator: &[u8],
) -> Result<(), Failure> {
    let report = ConformanceReportV1::from_canonical_cbor(cnr1)
        .map_err(|_| Failure::Refused(ReportAttestationErrorV1::EmbeddedReport.to_string()))?;
    let profile_digest = ConformanceProfileV1::from_canonical_cbor(profile)
        .map_err(|_| Failure::Refused("--profile is not a valid CPF1 profile".to_owned()))?
        .profile_digest;
    for (name, matches) in [
        (
            "--subject",
            *blake3::hash(subject).as_bytes() == report.subject_artifact_digest,
        ),
        ("--profile", profile_digest == report.profile_digest),
        (
            "--fixture-bundle",
            *blake3::hash(fixture_bundle).as_bytes() == report.fixture_bundle_digest,
        ),
        (
            "--evaluator",
            *blake3::hash(evaluator).as_bytes() == report.evaluator_binary_digest,
        ),
    ] {
        if !matches {
            return Err(Failure::Refused(format!(
                "{name} does not match the report"
            )));
        }
    }
    Ok(())
}

fn sign_release(flags: &Flags) -> Outcome {
    flags.require(&["evaluator", "key", "out"])?;
    let release = EvaluatorReleaseV1 {
        protocol_digest: flags.hex("protocol-digest")?,
        protocol_version: flags.text("protocol-version")?,
        source_digest: flags.hex("source-digest")?,
        build_provenance_digest: flags.hex("provenance-digest")?,
    };
    let key = flags.signing_key("key")?;
    let evaluator = flags.file("evaluator", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    registered(key, KeyRoleV1::ConformanceEvaluatorSigning).and_then(
        |(mut registry, material, identity, key_id)| {
            sign_evaluator_release_v1(&evaluator, &release, &mut registry, &material, identity)
                .map_err(refuse)
                .and_then(|envelope| flags.create("out", &envelope))
                .map(|()| format!("signed {}", hex_digest(&key_id)))
        },
    )
}

fn trust_policy(flags: &Flags) -> Outcome {
    flags.require(&["snapshot", "operator-key", "out"])?;
    if flags.has("previous") != flags.has("previous-snapshot") {
        return Err(usage("--previous and --previous-snapshot go together"));
    }
    flags.at_most_once("previous-snapshot")?;
    let policy_id = flags.text("policy-id")?;
    let minimum_version = flags.text("minimum-protocol-version")?;
    let valid_through = flags.text("valid-through")?;
    let evaluator_roots = flags.keys("evaluator-key")?;
    let report_roots = flags.keys("report-key")?;
    let history_roots = flags.keys("history-key")?;
    let trap_roots = flags.keys("trap-key")?;
    let evidence_roots = flags.keys("ni-evidence-key")?;
    let next_operator = flags
        .has("next-operator-key")
        .then(|| flags.hex("next-operator-key"))
        .transpose()?;
    let mut revoked = BTreeMap::new();
    for (name, kind) in [
        ("revoked-key-id", ConformanceRevocationKindV1::KeyId),
        (
            "revoked-evaluator",
            ConformanceRevocationKindV1::EvaluatorBinary,
        ),
        ("revoked-report", ConformanceRevocationKindV1::Report),
        (
            "revoked-checkpoint",
            ConformanceRevocationKindV1::Checkpoint,
        ),
    ] {
        for digest in flags.keys(name)? {
            revoked.insert(conformance_revocation_key_v1(kind, &digest), [0; 32]);
        }
    }
    let operator = flags.signing_key("operator-key")?;
    let operator_public = operator.verifying_key().to_bytes();
    let snapshot = flags.file("snapshot", MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)?;
    let record = bound_snapshot(&snapshot, &valid_through)?;
    for (name, roots) in [
        ("--report-key", &report_roots),
        ("--evaluator-key", &evaluator_roots),
        ("--history-key", &history_roots),
        ("--trap-key", &trap_roots),
        ("--ni-evidence-key", &evidence_roots),
    ] {
        if roots.contains(&operator_public) {
            return Err(Failure::Refused(format!(
                "the operator key is also a {name} root"
            )));
        }
    }
    if next_operator == Some(operator_public) {
        return Err(Failure::Refused(
            "the operator key is also the next operator key".to_owned(),
        ));
    }
    let previous = continued_policy(flags, &operator, &snapshot, &record)?;
    let predecessor = previous.as_ref().map(|(policy, _)| policy.clone());
    let (epoch, previous_digest, previous_root) = previous.map_or(Ok((1, None, None)), |link| {
        link.0
            .epoch
            .checked_add(1)
            .map(|epoch| (epoch, Some(link.1), link.0.revocation_set_root))
            .ok_or_else(|| Failure::Refused("the previous epoch is the last one".to_owned()))
    })?;
    let set = extended_set(flags, previous_root, &revoked)?;
    let mut policy = ConformanceTrustPolicyV1 {
        policy_id,
        epoch,
        previous_policy_digest: previous_digest,
        trust_policy_snapshot_digest: *blake3::hash(&snapshot).as_bytes(),
        evaluator_release_roots: evaluator_roots,
        report_signing_roots: report_roots,
        history_signing_roots: history_roots,
        trap_reproduction_roots: trap_roots,
        non_interference_evidence_roots: evidence_roots,
        revocation_set_root: set.root,
        minimum_evaluator_protocol_version: minimum_version,
        offline_valid_through: valid_through,
        next_operator_public_key: next_operator,
        operator_signature: [0; 64],
    };
    let message = policy.operator_signature_message_v1().map_err(refuse)?;
    predecessor
        .iter()
        .try_for_each(|predecessor| check_minimum_protocol_v1(predecessor, &policy))
        .map_err(refuse)?;
    policy.operator_signature = operator.sign(&message).to_bytes();
    let bytes = policy.to_canonical_cbor().map_err(refuse)?;
    publish(Path::new(flags.value("out")), &bytes, &set.new_files)?;
    Ok(written_line(&bytes))
}

fn generate_key(flags: &Flags) -> Outcome {
    flags.require(&["out"])?;
    let out = Path::new(flags.value("out"));
    // Nothing is asked for and no key is made for a destination that cannot take it.
    check_secret_destination(out)?;
    new_passphrase_v1(&mut ask_terminal)
        .and_then(|passphrase| {
            let key = pos_crypto::signing::generate_keypair().0;
            encrypted_key_file_v1(&key, &passphrase).map(|file| (key, file))
        })
        .map_err(refuse)
        .and_then(|(key, file)| {
            create_file(out, file.as_bytes(), SECRET_FILE_MODE).map(|()| public_key_line(&key))
        })
}

/// Refuse a destination that cannot take a new file only its owner may read.
fn check_secret_destination(out: &Path) -> Result<(), Failure> {
    check_destination(out)?;
    #[cfg(unix)]
    sync_parent(out).map_err(|error| write_failure(out, &error))?;
    stage_file(out, &[], SECRET_FILE_MODE).map(drop)
}

/// Ask for a passphrase on the controlling terminal, without echo.
fn ask_terminal(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    rpassword::prompt_password(prompt).map(Zeroizing::new)
}

fn sign_erasure_bundle(flags: &Flags) -> Outcome {
    flags.require(&["bundle", "key", "out"])?;
    check_destination(Path::new(flags.value("out")))?;
    let bytes = flags.file("bundle", ERASURE_BUNDLE_BYTES)?;
    let bundle = LocalErasureBundleV1::from_canonical_cbor(&bytes)
        .map_err(|_| Failure::Refused("--bundle is not a canonical ELB1".to_owned()))?;
    show_bundle(&bundle);
    let key = flags
        .key_file("key")
        .and_then(|bytes| encrypted_key("key", &bytes))?;
    sign_erasure_bundle_v1(&bundle, &key)
        .map_err(refuse)
        .and_then(|signature| flags.create("out", &signature))
        .map(|()| {
            format!(
                "signed {} {}",
                bundle.issued_by,
                hex_digest(&key.verifying_key().to_bytes())
            )
        })
}

/// Show on stderr what a signature over `bundle` would authorize, before the passphrase is asked
/// for.
fn show_bundle(bundle: &LocalErasureBundleV1) {
    drop(writeln!(
        std::io::stderr().lock(),
        "issued_by {}\nsigner_key_id {}\nstore_identity {}\nexpiry {} (Unix seconds; 0 never expires)",
        bundle.issued_by,
        bundle.signer_key_id,
        hex_digest(&bundle.store_identity.digest()),
        bundle.expiry
    ));
}

fn public_key(flags: &Flags) -> Outcome {
    flags.require(&["key"])?;
    flags.signing_key("key").map(|key| public_key_line(&key))
}

fn public_key_line(key: &SigningKey) -> String {
    format!("public-key {}", hex_digest(&key.verifying_key().to_bytes()))
}

/// The values of a `trust-snapshot` command line.
struct SnapshotRequest {
    policy_id: String,
    epoch: u64,
    revoked_key_ids: BTreeSet<String>,
    revoked_artifacts: BTreeSet<[u8; 32]>,
    valid_through: String,
    previous_operator: Option<[u8; 32]>,
    bundle_roots: BundleRoots,
}

/// The public key of each `--bundle-root` key id.
type BundleRoots = BTreeMap<String, [u8; 32]>;

/// The predecessor digest of a new snapshot, the minimum versions and the trust roots it holds.
type Carried = (
    Option<[u8; 32]>,
    Vec<MinimumArtifactVersionV1>,
    Vec<TrustPolicyRootV1>,
);

impl SnapshotRequest {
    fn parse(flags: &Flags) -> Result<Self, Failure> {
        let policy_id = flags.text("policy-id")?;
        let epoch = epoch_number(&flags.text("epoch")?)?;
        let revoked_key_ids = revoked_key_ids(flags)?;
        let revoked_artifacts = flags.keys("revoked-artifact")?.into_iter().collect();
        let valid_through = flags.text("valid-through")?;
        parse_offline_valid_through_v1(&valid_through)
            .map_err(|_| usage("--valid-through is not YYYY-MM-DDTHH:MM:SSZ"))?;
        let (previous_operator, bundle_roots) = previous_operator_key(flags)
            .and_then(|key| bundle_roots(flags).map(|roots| (key, roots)))?;
        Ok(Self {
            policy_id,
            epoch,
            revoked_key_ids,
            revoked_artifacts,
            valid_through,
            previous_operator,
            bundle_roots,
        })
    }

    /// Check that a first record is epoch 1 and take over what `previous` holds.
    fn carry(
        &mut self,
        previous: Option<&(TrustPolicySnapshotV1, [u8; 32])>,
        operator: [u8; 32],
    ) -> Result<Carried, Failure> {
        if previous.is_none() && self.epoch != 1 {
            return Err(refuse("a snapshot without --previous is epoch 1"));
        }
        let draft = MinimumArtifactVersionV1::draft_floor_v1();
        let record = previous.map(|(record, _)| record);
        let added = (&self.bundle_roots, &self.revoked_key_ids);
        snapshot_roots(operator, record, added).map(|roots| match previous {
            Some((record, digest)) => {
                self.revoked_key_ids
                    .extend(record.revoked_key_ids.iter().cloned());
                self.revoked_artifacts
                    .extend(record.revoked_artifact_digests.iter().copied());
                let raised =
                    MinimumArtifactVersionV1::raised_v1(record.minimum_versions.clone(), draft);
                (Some(*digest), raised, roots)
            }
            None => (None, draft, roots),
        })
    }

    /// The canonical signed TPS1 bytes of this request after `previous`.
    fn sign(
        mut self,
        previous: Option<&(TrustPolicySnapshotV1, [u8; 32])>,
        operator: &SigningKey,
    ) -> Result<Vec<u8>, Failure> {
        let public = operator.verifying_key().to_bytes();
        let (previous_snapshot_digest, minimum_versions, trust_roots) =
            self.carry(previous, public)?;
        let mut snapshot = TrustPolicySnapshotV1 {
            policy_id: self.policy_id,
            epoch: self.epoch,
            effective_timeline_position: 0,
            trust_roots,
            revoked_key_ids: self.revoked_key_ids.into_iter().collect(),
            revoked_artifact_digests: self.revoked_artifacts.into_iter().collect(),
            minimum_versions,
            offline_valid_through: self.valid_through,
            previous_snapshot_digest,
            operator_signature: [0; 64],
        };
        previous
            .iter()
            .try_for_each(|(record, digest)| {
                check_trust_snapshot_successor_v1(record, digest, &snapshot)
            })
            .map_err(refuse)?;
        snapshot
            .operator_signature_message_v1()
            .map_err(refuse)
            .and_then(|message| {
                snapshot.operator_signature = operator.sign(&message).to_bytes();
                snapshot
                    .verify_operator_signature_v1(&public, OPERATOR_ROLE)
                    .map_err(refuse)
            })
            .and_then(|()| snapshot.to_canonical_cbor().map_err(refuse))
    }
}

/// A positive epoch written as its own decimal digits, with no sign or leading zero.
fn epoch_number(text: &str) -> Result<u64, Failure> {
    text.parse()
        .ok()
        .filter(|epoch: &u64| *epoch > 0 && epoch.to_string() == text)
        .ok_or_else(|| usage("--epoch is not a positive number"))
}

/// The `--previous-operator-key` of a `trust-snapshot` command line, which needs `--previous`.
fn previous_operator_key(flags: &Flags) -> Result<Option<[u8; 32]>, Failure> {
    flags.at_most_once("previous")?;
    flags.at_most_once("previous-operator-key")?;
    if !flags.has("previous-operator-key") {
        return Ok(None);
    }
    if !flags.has("previous") {
        return Err(usage("--previous-operator-key needs --previous"));
    }
    let key = flags.hex("previous-operator-key")?;
    VerifyingKey::from_bytes(&key)
        .map(|_| Some(key))
        .map_err(|_| usage("--previous-operator-key is not an Ed25519 public key"))
}

/// The trust roots of a snapshot in key id order: the operator key, the `erasure-bundle/` roots
/// of `previous` and the `added` ones, none of which `revoked` or `previous` may revoke. Each
/// bundle root in `revoked`, the newly given revocations, is one of `previous`.
fn snapshot_roots(
    operator: [u8; 32],
    previous: Option<&TrustPolicySnapshotV1>,
    (added, revoked): (&BundleRoots, &BTreeSet<String>),
) -> Result<Vec<TrustPolicyRootV1>, Failure> {
    let carried = previous.map_or(&[][..], |record| &record.revoked_key_ids);
    if let Some(key_id) = added
        .keys()
        .find(|key_id| revoked.contains(*key_id) || carried.contains(key_id))
    {
        return Err(Failure::Refused(format!(
            "--bundle-root {key_id} is revoked"
        )));
    }
    let mut roots: BTreeMap<String, TrustPolicyRootV1> = previous
        .into_iter()
        .flat_map(|record| &record.trust_roots)
        .filter(|root| root.key_id.starts_with(ERASURE_BUNDLE_ROOT_PREFIX_V1))
        .map(|root| (root.key_id.clone(), root.clone()))
        .collect();
    if let Some(key_id) = revoked
        .iter()
        .find(|key_id| is_bundle_root_id(key_id) && !roots.contains_key(*key_id))
    {
        return Err(Failure::Refused(format!(
            "--revoked-key-id {key_id} names no root of --previous"
        )));
    }
    for (key_id, public_key) in added {
        let root = roots
            .entry(key_id.clone())
            .or_insert_with(|| ed25519_root(key_id, *public_key));
        if root.public_key != *public_key {
            return Err(Failure::Refused(format!(
                "--bundle-root {key_id} has another key in --previous"
            )));
        }
    }
    roots.insert(
        OPERATOR_ROLE.to_owned(),
        ed25519_root(OPERATOR_ROLE, operator),
    );
    let mut keys = BTreeSet::new();
    if !roots.values().all(|root| keys.insert(root.public_key)) {
        return Err(refuse("two trust roots hold the same key"));
    }
    Ok(roots.into_values().collect())
}

fn ed25519_root(key_id: &str, public_key: [u8; 32]) -> TrustPolicyRootV1 {
    TrustPolicyRootV1 {
        key_id: key_id.to_owned(),
        root_version: 1,
        algorithm: "Ed25519".to_owned(),
        public_key,
    }
}

/// The `--bundle-root` values, each key id once.
fn bundle_roots(flags: &Flags) -> Result<BundleRoots, Failure> {
    let mut roots = BundleRoots::new();
    for value in flags.texts("bundle-root")? {
        let (key_id, public_key) = bundle_root(&value).ok_or_else(|| {
            usage("--bundle-root is not erasure-bundle/NAME=64 hex digits of a public key")
        })?;
        if roots.insert(key_id, public_key).is_some() {
            return Err(usage("--bundle-root names a root twice"));
        }
    }
    Ok(roots)
}

/// The key id and public key of one `erasure-bundle/NAME=HEX` value.
fn bundle_root(value: &str) -> Option<(String, [u8; 32])> {
    value.split_once('=').and_then(|(key_id, digits)| {
        decode_hex_digest(digits)
            .filter(|key| is_bundle_root_id(key_id) && VerifyingKey::from_bytes(key).is_ok())
            .map(|key| (key_id.to_owned(), key))
    })
}

/// Whether `key_id` is a name under `erasure-bundle/`.
fn is_bundle_root_id(key_id: &str) -> bool {
    key_id
        .strip_prefix(ERASURE_BUNDLE_ROOT_PREFIX_V1)
        .is_some_and(|name| !name.is_empty())
}

/// Whether `id` is the only form that revokes a conformance or ELB1 signer key, or names a bundle
/// root.
fn revokes_a_key(id: &str) -> bool {
    is_bundle_root_id(id)
        || id
            .strip_prefix(ERASURE_SIGNER_KEY_PREFIX_V1)
            .and_then(decode_hex_digest)
            .is_some_and(|public_key| local_erasure_signer_key_id_v1(&public_key) == id)
        || id
            .strip_prefix("ckr1-")
            .and_then(decode_hex_digest)
            .is_some_and(|key_id| conformance_revoked_key_id_v1(&key_id) == id)
}

/// The `--revoked-key-id` values, each a conformance, ELB1 signer or bundle root key id.
fn revoked_key_ids(flags: &Flags) -> Result<BTreeSet<String>, Failure> {
    let ids = flags.texts("revoked-key-id")?;
    if ids.iter().all(|id| revokes_a_key(id)) {
        Ok(ids.into_iter().collect())
    } else {
        Err(usage(
            "--revoked-key-id is not ckr1- or erasure-signer/ and 64 lowercase hex digits, or erasure-bundle/NAME",
        ))
    }
}

fn trust_snapshot(flags: &Flags) -> Outcome {
    flags.require(&["operator-key", "out"])?;
    let request = SnapshotRequest::parse(flags)?;
    let operator = flags.signing_key("operator-key")?;
    let signer = request
        .previous_operator
        .unwrap_or_else(|| operator.verifying_key().to_bytes());
    let previous = previous_snapshot(flags, &signer)?;
    request
        .sign(previous.as_ref(), &operator)
        .and_then(|bytes| written(flags, &bytes))
}

/// The record and digest of the `--previous` snapshot, whose root `signer` must be.
fn previous_snapshot(
    flags: &Flags,
    signer: &[u8; 32],
) -> Result<Option<(TrustPolicySnapshotV1, [u8; 32])>, Failure> {
    if !flags.has("previous") {
        return Ok(None);
    }
    let bytes = flags.file("previous", MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)?;
    let record = TrustPolicySnapshotV1::from_canonical_cbor(&bytes).map_err(refuse)?;
    check_previous(&record, signer)?;
    Ok(Some((record, *blake3::hash(&bytes).as_bytes())))
}

/// Refuse a previous record that breaks the operator-root rule, or whose operator root is not
/// `signer`.
fn check_previous(record: &TrustPolicySnapshotV1, signer: &[u8; 32]) -> Result<(), Failure> {
    let problem = match trust_snapshot_host_operator_root_v1(record) {
        None => "the previous record breaks the operator-root rule",
        Some(root) if root != *signer => {
            "the previous record's trust root is not the expected operator key"
        }
        Some(_) => return Ok(()),
    };
    Err(Failure::Refused(problem.to_owned()))
}

/// Refuse an operator key that does not continue the `previous` record: the key it hands over to,
/// or else the key that signed it.
fn check_continuity(
    previous: &ConformanceTrustPolicyV1,
    operator: &SigningKey,
) -> Result<(), Failure> {
    let key = operator.verifying_key();
    let continues = previous.next_operator_public_key.map_or_else(
        || previous.has_operator_signature(&key),
        |next| next == key.to_bytes(),
    );
    if continues {
        Ok(())
    } else {
        Err(Failure::Refused(
            "the operator key does not continue the previous record".to_owned(),
        ))
    }
}

/// Write the new node files and then `out`. A refusal leaves none of them.
///
/// `out` is checked and its bytes are staged beside it before any node is written.
fn publish(out: &Path, bytes: &[u8], nodes: &[(PathBuf, Vec<u8>)]) -> Result<(), Failure> {
    check_destination(out)?;
    let staged = stage_file(out, bytes, SHARED_FILE_MODE)?;
    let mut created = Vec::new();
    let result = nodes
        .iter()
        .try_for_each(|(path, node)| {
            create_file(path, node, SHARED_FILE_MODE).map(|()| created.push(path))
        })
        .and_then(|()| link_file(&staged, out));
    if result.is_err() {
        for path in created {
            drop(std::fs::remove_file(path));
        }
    }
    result
}

/// Refuse a destination that is empty, exists or names a directory.
fn check_destination(out: &Path) -> Result<(), Failure> {
    let problem = if out.as_os_str().is_empty() {
        Some("it names no file")
    } else if out.symlink_metadata().is_ok() {
        Some("it already exists")
    } else if out.as_os_str().as_encoded_bytes().ends_with(b"/") {
        Some("it names a directory")
    } else {
        None
    };
    problem.map_or(Ok(()), |problem| {
        Err(Failure::Refused(format!(
            "cannot write {}: {problem}",
            out.display()
        )))
    })
}

/// The policy and digest of the `--previous` record, when the flag is given.
fn previous_policy(flags: &Flags) -> Result<Option<(ConformanceTrustPolicyV1, [u8; 32])>, Failure> {
    if !flags.has("previous") {
        return Ok(None);
    }
    flags.require(&["previous"])?;
    let bytes = flags.file("previous", MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1)?;
    ConformanceTrustPolicyV1::from_canonical_cbor(&bytes)
        .map_err(refuse)
        .map(|policy| Some((policy, *blake3::hash(&bytes).as_bytes())))
}

/// The `--snapshot` record. It has a readable bound that `valid_through` is not later than, and
/// it can be continued by the single-root rule.
fn bound_snapshot(snapshot: &[u8], valid_through: &str) -> Result<TrustPolicySnapshotV1, Failure> {
    let record = TrustPolicySnapshotV1::from_canonical_cbor(snapshot).map_err(refuse)?;
    let instant = |text| pos_conformance::parse_offline_valid_through_v1(text).ok();
    let bound = instant(&record.offline_valid_through)
        .ok_or_else(|| refuse("the snapshot's end is not a UTC instant"))?;
    if instant(valid_through).is_some_and(|end| end > bound) {
        return Err(refuse("the trust policy outlives its snapshot"));
    }
    if trust_snapshot_single_root_v1(&record).is_none() {
        return Err(refuse("--snapshot breaks the single-root rule"));
    }
    Ok(record)
}

/// The `--previous` record and its digest, when the operator key continues it and `--snapshot`
/// follows the `--previous-snapshot` it binds.
fn continued_policy(
    flags: &Flags,
    operator: &SigningKey,
    snapshot: &[u8],
    record: &TrustPolicySnapshotV1,
) -> Result<Option<(ConformanceTrustPolicyV1, [u8; 32])>, Failure> {
    let previous = previous_policy(flags)?;
    if let Some((previous, _)) = &previous {
        check_continuity(previous, operator)?;
        check_previous_snapshot(flags, previous, snapshot, record)?;
    }
    Ok(previous)
}

/// Refuse a `--previous-snapshot` that `previous` does not bind, or a `--snapshot` that is neither
/// that record nor a successor of it.
fn check_previous_snapshot(
    flags: &Flags,
    previous: &ConformanceTrustPolicyV1,
    snapshot: &[u8],
    record: &TrustPolicySnapshotV1,
) -> Result<(), Failure> {
    let bytes = flags.file("previous-snapshot", MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)?;
    let digest = *blake3::hash(&bytes).as_bytes();
    if digest != previous.trust_policy_snapshot_digest {
        return Err(refuse(
            "the previous record does not bind --previous-snapshot",
        ));
    }
    if bytes == snapshot {
        return Ok(());
    }
    let bound = TrustPolicySnapshotV1::from_canonical_cbor(&bytes).map_err(refuse)?;
    check_trust_snapshot_successor_v1(&bound, &digest, record).map_err(refuse)
}

/// A revocation set and the node files it still needs.
struct RevocationSet {
    root: Option<[u8; 32]>,
    new_files: Vec<(PathBuf, Vec<u8>)>,
}

/// The set `previous` plus `added`, over the node files of `--revocations-dir`. Nothing is
/// written.
fn extended_set(
    flags: &Flags,
    previous: Option<[u8; 32]>,
    added: &BTreeMap<Vec<u8>, [u8; 32]>,
) -> Result<RevocationSet, Failure> {
    if previous.is_none() && added.is_empty() {
        return Ok(RevocationSet {
            root: None,
            new_files: Vec::new(),
        });
    }
    flags.require(&["revocations-dir"])?;
    let directory = NodeDirectory(PathBuf::from(flags.value("revocations-dir")));
    if !directory.0.is_dir() {
        return Err(Failure::Refused(format!(
            "{} is not a directory",
            directory.0.display()
        )));
    }
    let update = ConformanceManifestTrieV1 {
        kind: ConformanceManifestKindV1::RevocationSet,
        source: &directory,
    }
    .apply(previous, added, &BTreeSet::new())
    .map_err(refuse)?;
    let mut new_files = Vec::new();
    for (digest, bytes) in update.nodes {
        match directory.node(&digest).map_err(refuse)? {
            None => new_files.push((directory.path(&digest), bytes)),
            Some(existing) if existing.as_ref() == bytes.as_slice() => {}
            Some(_) => {
                return Err(Failure::Refused(format!(
                    "{} holds other bytes",
                    directory.path(&digest).display()
                )))
            }
        }
    }
    Ok(RevocationSet {
        root: update.root,
        new_files,
    })
}

/// A directory of revocation-set node files.
struct NodeDirectory(PathBuf);

impl NodeDirectory {
    fn path(&self, digest: &[u8; 32]) -> PathBuf {
        self.0.join(format!("{}.csn1", hex_digest(digest)))
    }
}

impl ManifestNodeSourceV1 for NodeDirectory {
    type Error = std::io::Error;

    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Self::Error> {
        match std::fs::File::open(self.path(digest)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            opened => opened
                .and_then(|file| read_bounded(file, MAX_STORE_MANIFEST_NODE_BYTES_V1))
                .map(|bytes| Some(Cow::Owned(bytes))),
        }
    }
}

fn written(flags: &Flags, bytes: &[u8]) -> Outcome {
    flags.create("out", bytes)?;
    Ok(written_line(bytes))
}

fn written_line(bytes: &[u8]) -> String {
    format!("written {}", hex_digest(blake3::hash(bytes).as_bytes()))
}

type Registered = (
    KeyRegistryStateV1,
    SigningKeyMaterial,
    KeyIdentityV1,
    [u8; 32],
);

fn registered(signing_key: SigningKey, role: KeyRoleV1) -> Result<Registered, Failure> {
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
        .map_err(refuse)
        .map(|_| (registry, material, identity, key_id))
}

fn refuse(error: impl std::fmt::Display) -> Failure {
    Failure::Refused(error.to_string())
}

fn usage(message: &str) -> Failure {
    Failure::Usage(message.to_owned())
}

/// At most one byte more than `max_bytes` of the file, so that an oversized one shows.
fn read_bounded(file: std::fs::File, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map(|_| bytes)
}

fn read(path: &OsStr, max_bytes: usize) -> Result<Vec<u8>, Failure> {
    let bytes = std::fs::File::open(path)
        .and_then(|file| read_bounded(file, max_bytes))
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
                let value = pair
                    .get(1)
                    .filter(|value| !value.as_encoded_bytes().starts_with(b"--"))
                    .ok_or_else(|| usage("a flag has no value"))?;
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
        self.0.iter().any(|(flag, _)| flag == name)
    }

    fn one(&self, name: &str) -> Result<&OsStr, Failure> {
        match self.all(name).as_slice() {
            [value] => Ok(*value),
            _ => Err(Failure::Usage(format!("--{name} is required exactly once"))),
        }
    }

    /// Refuse an optional flag that is repeated.
    fn at_most_once(&self, name: &str) -> Result<(), Failure> {
        if self.all(name).len() > 1 {
            Err(Failure::Usage(format!("--{name} may be given only once")))
        } else {
            Ok(())
        }
    }

    fn require(&self, names: &[&str]) -> Result<(), Failure> {
        names.iter().try_for_each(|name| self.one(name).map(drop))
    }

    /// The first value of a flag that `require` has already checked.
    fn value(&self, name: &str) -> &OsStr {
        self.all(name).first().copied().unwrap_or_default()
    }

    fn file(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, Failure> {
        read(self.value(name), max_bytes)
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

    /// The signing key of the key file named by the `name` flag.
    fn signing_key(&self, name: &str) -> Result<SigningKey, Failure> {
        self.key_file(name)
            .and_then(|bytes| key_from_file(name, &bytes))
    }

    /// The bytes of the key file named by the `name` flag, which may not be larger than a key
    /// file.
    fn key_file(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let path = self.value(name);
        // Sized for a whole key file, so that reading does not reallocate and copy a secret.
        let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_FILE_READ_BYTES));
        std::fs::File::open(path)
            .and_then(|file| {
                file.take(KEY_FILE_READ_BYTES as u64)
                    .read_to_end(&mut bytes)
            })
            .map_err(|error| {
                Failure::Refused(format!("cannot read {}: {error}", path.to_string_lossy()))
            })
            .and_then(|_| {
                if bytes.len() > MAX_KEY_FILE_BYTES_V1 {
                    Err(key_refusal(name, &OwnerKeyErrorV1::TooLarge))
                } else {
                    Ok(bytes)
                }
            })
    }

    /// Every value given for `name`, as text.
    fn texts(&self, name: &str) -> Result<Vec<String>, Failure> {
        self.all(name)
            .into_iter()
            .map(|value| {
                value
                    .to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Failure::Usage(format!("--{name} is not UTF-8")))
            })
            .collect()
    }

    /// The sorted 32-byte values given as hex for `name`.
    fn keys(&self, name: &str) -> Result<Vec<[u8; 32]>, Failure> {
        let mut keys = self
            .all(name)
            .into_iter()
            .map(|value| {
                value.to_str().and_then(decode_hex_digest).ok_or_else(|| {
                    Failure::Usage(format!("--{name} is not 64 lowercase hex digits"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        keys.sort_unstable();
        Ok(keys)
    }

    /// Write `bytes` to the new file named by the `name` flag, never replacing a file.
    fn create(&self, name: &str, bytes: &[u8]) -> Result<(), Failure> {
        let path = Path::new(self.value(name));
        check_destination(path).and_then(|()| create_file(path, bytes, SHARED_FILE_MODE))
    }
}

/// The signing key of a key file, which is an encrypted PEM or a hex seed.
fn key_from_file(name: &str, bytes: &[u8]) -> Result<SigningKey, Failure> {
    if bytes
        .windows(PEM_MARK.len())
        .any(|window| window == PEM_MARK)
    {
        encrypted_key(name, bytes)
    } else {
        seed_key(name, bytes)
    }
}

/// The signing key of an encrypted key file, opened with the passphrase typed at the terminal.
fn encrypted_key(name: &str, bytes: &[u8]) -> Result<SigningKey, Failure> {
    open_key_file_v1(bytes, &mut ask_terminal).map_err(|error| key_refusal(name, &error))
}

/// The refusal of the key file named by the `name` flag.
fn key_refusal(name: &str, error: &OwnerKeyErrorV1) -> Failure {
    Failure::Refused(format!("--{name}: {error}"))
}

/// The signing key of a seed file.
fn seed_key(name: &str, bytes: &[u8]) -> Result<SigningKey, Failure> {
    seed_from_file(bytes)
        .map(|seed| SigningKey::from_bytes(&seed))
        .ok_or_else(|| {
            Failure::Usage(format!(
                "--{name} is neither an encrypted key file nor 64 lowercase hex digits with an optional final line feed"
            ))
        })
}

/// Write `bytes` to the new file `path`, never replacing a file.
fn create_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Failure> {
    stage_file(path, bytes, mode).and_then(|staged| link_file(&staged, path))
}

fn write_failure(path: &Path, error: &std::io::Error) -> Failure {
    Failure::Refused(format!("cannot write {}: {error}", path.display()))
}

/// A temporary file, removed when dropped.
struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

/// Options that create a new file with at most the permissions `mode`.
fn new_file_options(mode: u32) -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    options
}

/// Refuse a secret file that did not get exactly the permissions it was created with.
#[cfg(unix)]
fn check_secret_mode(file: &std::fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.metadata().and_then(|metadata| {
        if mode == SECRET_FILE_MODE && metadata.permissions().mode() & 0o777 != mode {
            Err(std::io::Error::other(
                "it cannot be made readable and writable by its owner alone",
            ))
        } else {
            Ok(())
        }
    })
}

/// Write and sync `bytes` in a new temporary file beside `path`.
fn stage_file(path: &Path, bytes: &[u8], mode: u32) -> Result<Staged, Failure> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    // The name does not grow with the name of `path`, which may already be the longest allowed.
    let temporary = path.with_file_name(format!(
        ".sign-conformance.{}.{nanos}.tmp",
        std::process::id()
    ));
    let failed = |error: std::io::Error| write_failure(path, &error);
    let mut file = new_file_options(mode).open(&temporary).map_err(failed)?;
    let staged = Staged(temporary);
    let ready = Ok(());
    #[cfg(unix)]
    let ready = ready.and_then(|()| check_secret_mode(&file, mode));
    ready
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all())
        .map(move |()| staged)
        .map_err(failed)
}

/// Link a staged file into place, never replacing a file, and make the new name durable.
fn link_file(staged: &Staged, path: &Path) -> Result<(), Failure> {
    let linked = std::fs::hard_link(&staged.0, path);
    #[cfg(unix)]
    let linked = linked.and_then(|()| {
        // One sync then covers both the new name and the removal of the temporary one.
        drop(std::fs::remove_file(&staged.0));
        sync_parent(path).inspect_err(|_| drop(std::fs::remove_file(path)))
    });
    linked.map_err(|error| write_failure(path, &error))
}

/// Sync the directory that holds `path`.
#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent).and_then(|directory| directory.sync_all())
}

/// The seed of a key file: 64 lowercase hex digits and an optional final line feed.
fn seed_from_file(bytes: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let text = std::str::from_utf8(bytes).ok()?;
    decode_hex_digest(text.strip_suffix('\n').unwrap_or(text)).map(Zeroizing::new)
}
