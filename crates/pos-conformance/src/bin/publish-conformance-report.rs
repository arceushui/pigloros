//! Publishes, verifies and retires signed conformance reports in a publication store.
//!
//! ```text
//! publish-conformance-report init <STORE> --store-id ID <TRUST> <SIGNER>
//! publish-conformance-report publish-report <STORE> --envelope F --subject F --profile F
//!     --fixture-bundle F --evaluator F --evaluator-release F --limitations F
//!     --build-provenance F <TRUST> <HISTORY PINS> <SIGNER>
//! publish-conformance-report verify <STORE> --report-digest HEX <PINS> <HISTORY PINS> [<TRUST>]
//! publish-conformance-report publish-governance <STORE> --history F... [--record F]...
//!     [--segment F]... <TRUST> <HISTORY PINS> <SIGNER>
//! publish-conformance-report remove <STORE> --retention-record HEX --profile-digest HEX
//!     --today YYYY-MM-DD --current-stable-major N <TRUST> <HISTORY PINS> <SIGNER>
//! <PINS> = --operator-key HEX --anchor-epoch N --anchor-digest HEX --at YYYY-MM-DDTHH:MM:SSZ
//! <TRUST> = --trust-policy F... --trust-snapshot F... [--revocation-node F]... <PINS>
//! <HISTORY PINS> = --history-sequence N --history-digest HEX
//! <SIGNER> = --history-key F --valid-through YYYY-MM-DDTHH:MM:SSZ
//! ```
//!
//! `--trust-snapshot` names the TPS1 records the chain binds, at least one and at most as many as
//! there are `--trust-policy`. `--history-key` is a file holding the Ed25519 seed of the history
//! signing key as 64 lowercase hex digits and an optional final line feed.
//!
//! One line goes to stdout on success (exit 0). A refusal prints `refused: <reason>` to stderr
//! (exit 1) and bad usage prints `usage: <reason>` to stderr (exit 2). Every input file is read
//! up to its size bound and refused beyond it. A store has one writer at a time: a command that
//! writes while another one does is refused, and `verify` runs at any time.

use ed25519_dalek::SigningKey;
use pos_conformance::conformance_publication::{
    ConformanceHistoryAnchorV1, ConformancePublicationErrorV1, ConformancePublisherV1,
    ConformanceStoreInitV1, ConformanceStoreInstanceV1, ConformanceTrustBundleV1,
    ConformanceTrustPinsV1, FilesystemPublicationStoreV1, GovernancePublicationV1,
    PublicationOutcomeV1, RemovalRequestV1, ReportPublicationV1, MAX_BUILD_PROVENANCE_BYTES_V1,
    MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1, MAX_PUBLISHED_LIMITATIONS_BYTES_V1,
    MAX_PUBLISHED_OBJECT_BYTES_V1, MAX_PUBLISHED_PROFILE_BYTES_V1,
};
use pos_conformance::{
    decode_hex_digest, hex_digest, parse_offline_valid_through_v1, ConformanceTrustAnchorV1,
    HistorySignerV1, ReportAttestationArtifactsV1, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
    MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1, MAX_REPORT_ATTESTATION_BYTES_V1,
    MAX_STORE_MANIFEST_NODE_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_core::{KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::public_key_from_verifying_key;
use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;

/// The signer name the history key is registered under.
const SIGNER_NAME: &str = "conformance-signer";
const SIGNER_EPOCH: u64 = 1;
/// 64 hex digits and a line feed.
const SEED_FILE_BYTES: usize = 65;
/// One byte past a whole seed file, so that a longer file is seen to be too long.
const SEED_READ_BYTES: usize = SEED_FILE_BYTES + 1;

const PINS: [&str; 4] = ["operator-key", "anchor-epoch", "anchor-digest", "at"];
const TRUST_FILES: [&str; 3] = ["trust-policy", "trust-snapshot", "revocation-node"];
const HISTORY_PINS: [&str; 2] = ["history-sequence", "history-digest"];
const SIGNER: [&str; 2] = ["history-key", "valid-through"];

enum Failure {
    Usage(String),
    Refused(String),
    Publication(ConformancePublicationErrorV1),
}

type Outcome = Result<String, Failure>;

fn main() -> ExitCode {
    match run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(line) => {
            drop(writeln!(std::io::stdout().lock(), "{line}"));
            ExitCode::SUCCESS
        }
        Err(Failure::Refused(message)) => refused(&message),
        Err(Failure::Publication(error)) => refused(&error.to_string()),
        Err(Failure::Usage(message)) => {
            drop(writeln!(std::io::stderr().lock(), "usage: {message}"));
            ExitCode::from(2)
        }
    }
}

fn refused(message: &str) -> ExitCode {
    drop(writeln!(std::io::stderr().lock(), "refused: {message}"));
    ExitCode::from(1)
}

fn run(arguments: &[OsString]) -> Outcome {
    let (Some(command), Some(store)) = (arguments.first(), arguments.get(1)) else {
        return Err(usage(
            "publish-conformance-report <command> <STORE> [flags]",
        ));
    };
    let store = Path::new(store);
    let rest = &arguments[2..];
    let writing = |names: &[&str]| {
        let groups: [&[&str]; 5] = [names, &PINS, &TRUST_FILES, &HISTORY_PINS, &SIGNER];
        Flags::parse(rest, &groups.concat())
    };
    match command.to_str() {
        Some("init") => {
            let groups: [&[&str]; 4] = [&["store-id"], &PINS, &TRUST_FILES, &SIGNER];
            init(store, &Flags::parse(rest, &groups.concat())?)
        }
        Some("publish-report") => publish_report(
            store,
            &writing(&[
                "envelope",
                "subject",
                "profile",
                "fixture-bundle",
                "evaluator",
                "evaluator-release",
                "limitations",
                "build-provenance",
            ])?,
        ),
        Some("verify") => {
            let groups: [&[&str]; 4] = [&["report-digest"], &PINS, &TRUST_FILES, &HISTORY_PINS];
            verify(store, &Flags::parse(rest, &groups.concat())?)
        }
        Some("publish-governance") => {
            publish_governance(store, &writing(&["history", "record", "segment"])?)
        }
        Some("remove") => remove(
            store,
            &writing(&[
                "retention-record",
                "profile-digest",
                "today",
                "current-stable-major",
            ])?,
        ),
        _ => Err(usage("unknown command")),
    }
}

/// The history signing key and the validity of the checkpoint it signs.
struct SignerFlags {
    registry: KeyRegistryStateV1,
    key: SigningKeyMaterial,
    identity: KeyIdentityV1,
    valid_through: String,
}

impl SignerFlags {
    fn load(flags: &Flags) -> Result<Self, Failure> {
        let valid_through = flags.text("valid-through")?;
        let signing_key = flags.signing_key("history-key")?;
        let public_key = public_key_from_verifying_key(&signing_key.verifying_key());
        let key = SigningKeyMaterial::new(signing_key);
        let identity = KeyIdentityV1::new(
            SIGNER_NAME,
            KeyRoleV1::ConformanceHistorySigning,
            SIGNER_EPOCH,
        );
        let mut registry = KeyRegistryStateV1::new();
        // A refusal here needs no report: signing refuses a key the registry does not hold.
        registry
            .register_key(KeyRegistrationV1::new(
                identity,
                key.material_digest(),
                Some(public_key),
            ))
            .ok();
        Ok(Self {
            registry,
            key,
            identity,
            valid_through,
        })
    }

    const fn signer(&mut self) -> HistorySignerV1<'_, KeyRegistryStateV1> {
        HistorySignerV1 {
            registry: &mut self.registry,
            key: &self.key,
            identity: self.identity,
        }
    }
}

fn init(store: &Path, flags: &Flags) -> Outcome {
    let store_id = flags.text("store-id")?;
    let trust = TrustFiles::load(flags)?;
    let mut signer = SignerFlags::load(flags)?;
    let valid_through = signer.valid_through.clone();
    // A fresh random key is the source of the random nonce.
    let store_nonce = pos_crypto::signing::generate_keypair().0.to_bytes();
    trust
        .with(|trust| {
            let input = ConformanceStoreInitV1 {
                instance: ConformanceStoreInstanceV1::Project,
                store_id: &store_id,
                store_nonce,
                trust: *trust,
                valid_through: &valid_through,
            };
            FilesystemPublicationStoreV1::init_v1(store, &input, &mut signer.signer())
        })
        .map_err(refuse)
        .map(|anchor| format!("{store_id} {}", anchor_words(anchor)))
}

/// The files a report attestation binds.
struct ArtifactFiles {
    subject: Vec<u8>,
    profile: Vec<u8>,
    fixture_bundle: Vec<u8>,
    evaluator: Vec<u8>,
}

impl ArtifactFiles {
    fn load(flags: &Flags) -> Result<Self, Failure> {
        Ok(Self {
            subject: flags.file("subject", MAX_PUBLISHED_OBJECT_BYTES_V1)?,
            profile: flags.file("profile", MAX_PUBLISHED_PROFILE_BYTES_V1)?,
            fixture_bundle: flags.file("fixture-bundle", MAX_PUBLISHED_OBJECT_BYTES_V1)?,
            evaluator: flags.file("evaluator", MAX_PUBLISHED_OBJECT_BYTES_V1)?,
        })
    }

    fn bound(&self) -> ReportAttestationArtifactsV1<'_> {
        ReportAttestationArtifactsV1 {
            subject_artifact: &self.subject,
            profile_cpf1: &self.profile,
            fixture_bundle: &self.fixture_bundle,
            evaluator_binary: &self.evaluator,
        }
    }
}

/// The input files of one report publication.
struct ReportFiles {
    envelope: Vec<u8>,
    artifacts: ArtifactFiles,
    evaluator_release: Vec<u8>,
    limitations: Vec<u8>,
    build_provenance: Vec<u8>,
}

impl ReportFiles {
    fn load(flags: &Flags) -> Result<Self, Failure> {
        Ok(Self {
            envelope: flags.file("envelope", MAX_REPORT_ATTESTATION_BYTES_V1)?,
            artifacts: ArtifactFiles::load(flags)?,
            evaluator_release: flags.file(
                "evaluator-release",
                MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
            )?,
            limitations: flags.file("limitations", MAX_PUBLISHED_LIMITATIONS_BYTES_V1)?,
            build_provenance: flags.file("build-provenance", MAX_BUILD_PROVENANCE_BYTES_V1)?,
        })
    }
}

/// What every command that writes to an existing store needs beside its own inputs.
struct WriteContext {
    trust: TrustFiles,
    anchor: ConformanceHistoryAnchorV1,
    signer: SignerFlags,
    publisher: ConformancePublisherV1<FilesystemPublicationStoreV1>,
}

impl WriteContext {
    /// Read the trust, the history pins and the signer, then open the store.
    fn load(store: &Path, flags: &Flags) -> Result<Self, Failure> {
        Ok(Self {
            trust: TrustFiles::load(flags)?,
            anchor: flags.history_anchor()?,
            signer: SignerFlags::load(flags)?,
            publisher: ConformancePublisherV1::new(open(store)?),
        })
    }
}

fn publish_report(store: &Path, flags: &Flags) -> Outcome {
    let files = ReportFiles::load(flags)?;
    let WriteContext {
        trust,
        anchor,
        mut signer,
        mut publisher,
    } = WriteContext::load(store, flags)?;
    let valid_through = signer.valid_through.clone();
    trust
        .with(|trust| {
            let input = ReportPublicationV1 {
                envelope: &files.envelope,
                evaluator_release: &files.evaluator_release,
                artifacts: files.artifacts.bound(),
                limitations: &files.limitations,
                build_provenance: &files.build_provenance,
                trust: *trust,
                valid_through: &valid_through,
            };
            publisher.publish_report_v1(&input, anchor, &mut signer.signer())
        })
        .map_err(refuse)
        .map(|published| {
            format!(
                "{} {} {}",
                hex_digest(&published.report_digest),
                outcome_word(published.outcome),
                anchor_words(published.checkpoint)
            )
        })
}

fn verify(store: &Path, flags: &Flags) -> Outcome {
    let digest = flags.hex("report-digest")?;
    let pins = flags.pins()?;
    let anchor = flags.history_anchor()?;
    let trust = TRUST_FILES
        .iter()
        .any(|name| flags.has(name))
        .then(|| TrustFiles::load(flags))
        .transpose()?;
    let publisher = ConformancePublisherV1::new(open(store)?);
    let result = trust.map_or_else(
        || publisher.verify_published_report_v1(&digest, pins, anchor),
        |trust| {
            trust.with(|trust| {
                publisher.verify_published_report_with_trust_v1(&digest, trust, anchor)
            })
        },
    );
    let verified = result.map_err(refuse)?;
    let withdrawn = if verified.withdrawals.is_empty() {
        ""
    } else {
        " withdrawn"
    };
    Ok(format!("{} verified{withdrawn}", hex_digest(&digest)))
}

/// The bytes of the `--history`, `--record` and `--segment` files.
struct GovernanceFiles {
    history: RecordFiles,
    records: RecordFiles,
    segments: RecordFiles,
}

impl GovernanceFiles {
    fn load(flags: &Flags) -> Result<Self, Failure> {
        let files = |name| {
            flags
                .all(name)
                .into_iter()
                .map(|path| read(path, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            history: files("history")?,
            records: files("record")?,
            segments: files("segment")?,
        })
    }
}

/// The bytes of each file as slices.
fn slices(files: &[Vec<u8>]) -> Vec<&[u8]> {
    files.iter().map(Vec::as_slice).collect()
}

fn publish_governance(store: &Path, flags: &Flags) -> Outcome {
    let GovernanceFiles {
        history,
        records,
        segments,
    } = GovernanceFiles::load(flags)?;
    if history.is_empty() {
        return Err(usage("--history is required"));
    }
    let history_refs = slices(&history);
    let record_refs = slices(&records);
    let segment_refs = slices(&segments);
    let WriteContext {
        trust,
        anchor,
        mut signer,
        mut publisher,
    } = WriteContext::load(store, flags)?;
    let valid_through = signer.valid_through.clone();
    trust
        .with(|trust| {
            let input = GovernancePublicationV1 {
                history: &history_refs,
                records: &record_refs,
                segments: &segment_refs,
                trust: *trust,
                valid_through: &valid_through,
            };
            publisher.publish_governance_v1(&input, anchor, &mut signer.signer())
        })
        .map_err(refuse)
        .map(|published| {
            format!(
                "{} {} {}",
                hex_digest(&published.profile_digest),
                anchor_words(published.checkpoint),
                outcome_word(published.outcome)
            )
        })
}

/// The flags that say what `remove` retires.
struct Retirement {
    retention_record_digest: [u8; 32],
    profile_digest: [u8; 32],
    today: String,
    current_stable_major: u64,
}

impl Retirement {
    fn load(flags: &Flags) -> Result<Self, Failure> {
        Ok(Self {
            retention_record_digest: flags.hex("retention-record")?,
            profile_digest: flags.hex("profile-digest")?,
            today: flags.text("today")?,
            current_stable_major: flags.number("current-stable-major")?,
        })
    }
}

fn remove(store: &Path, flags: &Flags) -> Outcome {
    let retirement = Retirement::load(flags)?;
    let WriteContext {
        trust,
        anchor,
        mut signer,
        mut publisher,
    } = WriteContext::load(store, flags)?;
    let valid_through = signer.valid_through.clone();
    trust
        .with(|trust| {
            let request = RemovalRequestV1 {
                retention_record_digest: retirement.retention_record_digest,
                profile_digest: retirement.profile_digest,
                today: &retirement.today,
                current_stable_major: retirement.current_stable_major,
                trust: *trust,
                anchor,
                valid_through: &valid_through,
            };
            publisher.remove_retired_v1(&request, &mut signer.signer())
        })
        .map_err(refuse)
        .map(|(removal, checkpoint)| {
            format!(
                "{} removed {}",
                hex_digest(&removal.artifact_digest),
                anchor_words(checkpoint)
            )
        })
}

/// A checkpoint as `<sequence> <digest>`.
fn anchor_words(anchor: ConformanceHistoryAnchorV1) -> String {
    format!(
        "{} {}",
        anchor.sequence,
        hex_digest(&anchor.checkpoint_digest)
    )
}

fn open(store: &Path) -> Result<FilesystemPublicationStoreV1, Failure> {
    FilesystemPublicationStoreV1::open_v1(store).map_err(refuse)
}

const fn outcome_word(outcome: PublicationOutcomeV1) -> &'static str {
    match outcome {
        PublicationOutcomeV1::Published => "published",
        PublicationOutcomeV1::AlreadyPublished => "already-published",
    }
}

fn usage(message: &str) -> Failure {
    Failure::Usage(message.to_owned())
}

const fn refuse(error: ConformancePublicationErrorV1) -> Failure {
    Failure::Publication(error)
}

fn read(path: &OsStr, max_bytes: usize) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(max_bytes as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| cannot_read(path, &error))?;
    if bytes.len() > max_bytes {
        return Err(refuse(ConformancePublicationErrorV1::InputTooLarge));
    }
    Ok(bytes)
}

fn cannot_read(path: &OsStr, error: &std::io::Error) -> Failure {
    Failure::Refused(format!("cannot read {}: {error}", path.to_string_lossy()))
}

/// The seed of a key file: 64 lowercase hex digits and an optional final line feed.
fn seed_from_file(bytes: &[u8]) -> Option<[u8; 32]> {
    let text = std::str::from_utf8(bytes).ok()?;
    decode_hex_digest(text.strip_suffix('\n').unwrap_or(text))
}

/// Overwrite secret bytes before their memory is freed.
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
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

    fn number<T: FromStr>(&self, name: &str) -> Result<T, Failure> {
        self.text(name)?
            .parse()
            .map_err(|_| Failure::Usage(format!("--{name} is not a number")))
    }

    fn history_anchor(&self) -> Result<ConformanceHistoryAnchorV1, Failure> {
        Ok(ConformanceHistoryAnchorV1 {
            sequence: self.number("history-sequence")?,
            checkpoint_digest: self.hex("history-digest")?,
        })
    }

    /// The signing key of the seed file named by the `name` flag.
    fn signing_key(&self, name: &str) -> Result<SigningKey, Failure> {
        let path = self.one(name)?;
        // Sized for the whole read, so that it does not reallocate and copy the seed.
        let mut bytes = Vec::with_capacity(SEED_READ_BYTES);
        std::fs::File::open(path)
            .and_then(|file| file.take(SEED_READ_BYTES as u64).read_to_end(&mut bytes))
            .map_err(|error| cannot_read(path, &error))?;
        let key = seed_from_file(&bytes).map(|mut seed| {
            let key = SigningKey::from_bytes(&seed);
            wipe(&mut seed);
            key
        });
        wipe(&mut bytes);
        key.ok_or_else(|| {
            Failure::Usage(format!(
                "--{name} is not 64 lowercase hex digits with an optional final line feed"
            ))
        })
    }

    fn pins(&self) -> Result<ConformanceTrustPinsV1, Failure> {
        Ok(ConformanceTrustPinsV1 {
            operator_public_key: self.hex("operator-key")?,
            anchor: ConformanceTrustAnchorV1 {
                epoch: self.number("anchor-epoch")?,
                policy_digest: self.hex("anchor-digest")?,
            },
            trusted_utc_second: parse_offline_valid_through_v1(&self.text("at")?)
                .map_err(|_| Failure::Usage("--at is not YYYY-MM-DDTHH:MM:SSZ".to_owned()))?,
        })
    }
}

/// The bytes of each file of a repeated flag.
type RecordFiles = Vec<Vec<u8>>;

/// Each policy of the chain binds at most one snapshot, and the newest needs one.
fn check_snapshot_count(snapshots: usize, policies: usize) -> Result<(), Failure> {
    if snapshots == 0 || snapshots > policies {
        return Err(usage(
            "give --trust-snapshot at least once and at most as often as --trust-policy",
        ));
    }
    Ok(())
}

/// The bytes of the `--trust-policy`, `--trust-snapshot` and `--revocation-node` files.
fn read_trust_records(flags: &Flags) -> Result<[RecordFiles; 3], Failure> {
    let [chain, snapshots, nodes] = TRUST_FILES.map(|name| flags.all(name));
    check_snapshot_count(snapshots.len(), chain.len())?;
    let files = |paths: Vec<&OsStr>, max_bytes| {
        paths
            .into_iter()
            .map(|path| read(path, max_bytes))
            .collect::<Result<Vec<_>, _>>()
    };
    Ok([
        files(chain, MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1)?,
        files(snapshots, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)?,
        files(nodes, MAX_STORE_MANIFEST_NODE_BYTES_V1)?,
    ])
}

/// The CTP1 chain, TPS1 snapshot and revocation node files with the pins.
struct TrustFiles {
    chain: RecordFiles,
    snapshots: RecordFiles,
    nodes: RecordFiles,
    pins: ConformanceTrustPinsV1,
}

impl TrustFiles {
    fn load(flags: &Flags) -> Result<Self, Failure> {
        let [chain, snapshots, nodes] = read_trust_records(flags)?;
        Ok(Self {
            chain,
            snapshots,
            nodes,
            pins: flags.pins()?,
        })
    }

    fn with<R>(&self, use_bundle: impl FnOnce(&ConformanceTrustBundleV1<'_>) -> R) -> R {
        use_bundle(&ConformanceTrustBundleV1 {
            policy_chain: &slices(&self.chain),
            trust_policy_snapshots: &slices(&self.snapshots),
            revocation_nodes: &slices(&self.nodes),
            pins: self.pins,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{seed_from_file, wipe};

    #[test]
    fn a_seed_file_is_hex_with_an_optional_line_feed() {
        let digits = "07".repeat(32);
        assert_eq!(seed_from_file(digits.as_bytes()), Some([7; 32]));
        assert_eq!(
            seed_from_file(format!("{digits}\n").as_bytes()),
            Some([7; 32])
        );
        assert_eq!(seed_from_file(format!("{digits}\n\n").as_bytes()), None);
        assert_eq!(seed_from_file(&[0xff; 64]), None);
    }

    #[test]
    fn wiping_clears_every_byte() {
        let mut bytes = [7_u8; 4];
        wipe(&mut bytes);
        assert_eq!(bytes, [0; 4]);
    }
}
