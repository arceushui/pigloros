//! Signs conformance reports and evaluator releases, and generates the trust-policy fixtures.
//!
//! ```text
//! sign-conformance-report report --cnr1 F --subject F --profile F --fixture-bundle F
//!     --evaluator F --key F [--diagnostics-digest HEX] --out F
//! sign-conformance-report evaluator-release --evaluator F --protocol-digest HEX
//!     --protocol-version V --source-digest HEX --provenance-digest HEX --key F --out F
//! sign-conformance-report trust-policy --snapshot F --operator-key F [--report-key HEX...]
//!     [--evaluator-key HEX...] [--history-key HEX...] [--trap-key HEX...] [--ni-evidence-key HEX...]
//!     [--previous F] [--revoked-key-id HEX...] [--revoked-evaluator HEX...]
//!     [--revoked-report HEX...] [--revoked-checkpoint HEX...] [--revocations-dir DIR]
//!     [--next-operator-key HEX] --policy-id ID --minimum-protocol-version V --valid-through TS
//!     --out F
//! sign-conformance-report draft-snapshot --out F
//! ```
//!
//! A key file holds one Ed25519 seed as 64 lowercase hex digits and an optional final `\n`; any
//! other content is a usage error. The root keys of `trust-policy` are public keys given as 64
//! lowercase hex digits; a role the chain does not use has none. A flag value may not start with `--`. The
//! output file must not exist: it is written to a unique `.sign-conformance.<pid>.<nanos>.tmp` beside it, synced and linked into
//! place, so a failed write leaves nothing; an existing temporary file is never touched.
//!
//! One line goes to stdout on success (exit 0): `signed <key id>` for the two signing commands
//! and `written <blake3 of the output>` for the others. If that write fails the output file
//! stays and the exit is 1 with a stderr diagnostic. A refusal prints `refused: <reason>` to
//! stderr (exit 1) and bad usage prints `usage: <reason>` to stderr (exit 2); every flag, key
//! file and hex or text value is checked before any input file is read, except that
//! `--revocations-dir` is required only once `--previous` is known to need it. `--previous` names
//! the CTP1 record of the epoch before: the new record follows it and keeps its revocations.
//! `--revocations-dir` holds one `<node digest>.csn1` file per revocation-set node, and the new
//! nodes are written into it. The operator key must be the one the previous record hands over to,
//! or else the one that signed it. The keys in the
//! repository under `fixtures/conformance/trust` are test fixtures only and carry no authority.

use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::conformance_publication::{
    sign_evaluator_release_v1, EvaluatorReleaseV1, MAX_PUBLISHED_OBJECT_BYTES_V1,
};
use pos_conformance::{
    conformance_revocation_key_v1, decode_hex_digest, draft_trust_policy_snapshot_bytes_v1,
    hex_digest, sign_report_attestation_v1, ConformanceManifestKindV1, ConformanceManifestTrieV1,
    ConformanceProfileV1, ConformanceReportV1, ConformanceRevocationKindV1,
    ConformanceTrustPolicyV1, ManifestNodeSourceV1, ReportAttestationArtifactsV1,
    ReportAttestationErrorV1, TrustPolicySnapshotV1, MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1,
    MAX_STORE_MANIFEST_NODE_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_core::{KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1};
use pos_crypto::dsse::key_id_v1;
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::public_key_from_verifying_key;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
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
        Some("draft-snapshot") => {
            let flags = Flags::parse(rest, &["out"])?;
            flags.require(&["out"])?;
            draft_trust_policy_snapshot_bytes_v1()
                .map_err(refuse)
                .and_then(|snapshot| written(&flags, &snapshot))
        }
        _ => Err(usage("unknown command")),
    }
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
    let seed = flags.seed("key")?;
    let cnr1 = flags.file("cnr1", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let subject = flags.file("subject", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let profile = flags.file("profile", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let fixture_bundle = flags.file("fixture-bundle", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    let evaluator = flags.file("evaluator", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    check_subjects(&cnr1, &subject, &profile, &fixture_bundle, &evaluator)?;
    registered(&seed, KeyRoleV1::ConformanceReportSigning).and_then(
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
    let seed = flags.seed("key")?;
    let evaluator = flags.file("evaluator", MAX_PUBLISHED_OBJECT_BYTES_V1)?;
    registered(&seed, KeyRoleV1::ConformanceEvaluatorSigning).and_then(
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
    let operator = SigningKey::from_bytes(&flags.seed("operator-key")?);
    let operator_public = operator.verifying_key().to_bytes();
    let snapshot = flags.file("snapshot", MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)?;
    check_within_snapshot(&snapshot, &valid_through)?;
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
    let previous = previous_policy(flags)?;
    if let Some((previous, _)) = &previous {
        check_continuity(previous, &operator)?;
    }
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
    policy.operator_signature = operator.sign(&message).to_bytes();
    let bytes = policy.to_canonical_cbor().map_err(refuse)?;
    publish(Path::new(flags.value("out")), &bytes, &set.new_files)?;
    Ok(written_line(&bytes))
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
    let problem = if out.symlink_metadata().is_ok() {
        Some("it already exists")
    } else if out.as_os_str().as_encoded_bytes().ends_with(b"/") {
        Some("it names a directory")
    } else {
        None
    };
    if let Some(problem) = problem {
        return Err(Failure::Refused(format!(
            "cannot write {}: {problem}",
            out.display()
        )));
    }
    let staged = stage_file(out, bytes)?;
    let mut created = Vec::new();
    let result = nodes
        .iter()
        .try_for_each(|(path, node)| create_file(path, node).map(|()| created.push(path)))
        .and_then(|()| link_file(&staged, out));
    if result.is_err() {
        for path in created {
            drop(std::fs::remove_file(path));
        }
    }
    result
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

/// Refuse a snapshot without a readable bound, or a `valid_through` later than it.
fn check_within_snapshot(snapshot: &[u8], valid_through: &str) -> Result<(), Failure> {
    let bound = TrustPolicySnapshotV1::from_canonical_cbor(snapshot)
        .map_err(refuse)?
        .offline_valid_through;
    let instant = |text| pos_conformance::parse_offline_valid_through_v1(text).ok();
    let bound = instant(&bound).ok_or_else(|| refuse("the snapshot's end is not a UTC instant"))?;
    if instant(valid_through).is_some_and(|end| end > bound) {
        return Err(refuse("the trust policy outlives its snapshot"));
    }
    Ok(())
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
        let mut bytes = Vec::new();
        match std::fs::File::open(self.path(digest)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
            Ok(file) => file
                .take(MAX_STORE_MANIFEST_NODE_BYTES_V1 as u64 + 1)
                .read_to_end(&mut bytes)
                .map(|_| Some(Cow::Owned(bytes))),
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
        .map_err(refuse)
        .map(|_| (registry, material, identity, key_id))
}

fn refuse(error: impl std::fmt::Display) -> Failure {
    Failure::Refused(error.to_string())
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

    fn seed(&self, name: &str) -> Result<[u8; 32], Failure> {
        let path = self.value(name);
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| {
                file.take(SEED_FILE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|error| {
                Failure::Refused(format!("cannot read {}: {error}", path.to_string_lossy()))
            })?;
        seed_from_file(&bytes).ok_or_else(|| {
            Failure::Usage(format!(
                "--{name} is not 64 lowercase hex digits with an optional final line feed"
            ))
        })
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
        create_file(Path::new(self.value(name)), bytes)
    }
}

/// Write `bytes` to the new file `path`, never replacing a file.
fn create_file(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    stage_file(path, bytes).and_then(|staged| link_file(&staged, path))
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

/// Write and sync `bytes` in a new temporary file beside `path`.
fn stage_file(path: &Path, bytes: &[u8]) -> Result<Staged, Failure> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    // The name does not grow with the name of `path`, which may already be the longest allowed.
    let temporary = path.with_file_name(format!(
        ".sign-conformance.{}.{nanos}.tmp",
        std::process::id()
    ));
    let failed = |error: std::io::Error| write_failure(path, &error);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(failed)?;
    let staged = Staged(temporary);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map(move |()| staged)
        .map_err(failed)
}

/// Link a staged file into place, never replacing a file.
fn link_file(staged: &Staged, path: &Path) -> Result<(), Failure> {
    std::fs::hard_link(&staged.0, path).map_err(|error| write_failure(path, &error))
}

/// The seed of a key file: 64 lowercase hex digits and an optional final line feed.
fn seed_from_file(bytes: &[u8]) -> Option<[u8; 32]> {
    let text = std::str::from_utf8(bytes).ok()?;
    decode_hex_digest(text.strip_suffix('\n').unwrap_or(text))
}
