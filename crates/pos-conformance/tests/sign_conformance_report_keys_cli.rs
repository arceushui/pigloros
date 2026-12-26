#![cfg(target_os = "linux")]
//! Process tests of the key files, the `erasure-bundle/` roots and the ELB1 signing of
//! `sign-conformance-report`. Every key and passphrase here is a fixed test value.

use crate::support::publication_fixture::{hex, Sandbox};
use crate::support::TestResult;
use ed25519::pkcs8::{EncodePrivateKey as _, KeypairBytes, PublicKeyBytes};
use ed25519_dalek::{Signature, SigningKey, Verifier as _};
use pkcs8::pkcs5::{pbes2, scrypt};
use pkcs8::{EncryptedPrivateKeyInfoRef, LineEnding, PrivateKeyInfoRef, SecretDocument};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, encrypted_key_file_v1,
    new_passphrase_v1, open_key_file_v1, sign_erasure_bundle_v1, OwnerKeyErrorV1,
    TrustPolicyRootV1, TrustPolicySnapshotV1, MAX_KEY_FILE_BYTES_V1,
};
use pos_core::{
    local_erasure_bundle_signing_message_v1, local_erasure_signer_key_id_v1, ErasureReferenceV1,
    LocalErasureBundleSignatureV1, LocalErasureBundleV1, LocalErasureExecutionBindingV1,
    LocalErasureSignerIdentityV1,
};
use pos_store::trust_policy_registry::{
    DeploymentClockV1, DeploymentTrustPolicyRegistryV1, GatewayEpf1TrustRequestV1,
    OperatorReleaseTrustV1,
};
use rustix::fs::{Mode, OFlags};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, LocalModes};
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_sign-conformance-report");
const PASSPHRASE: &str = "fixed test passphrase, not a secret";
const OTHER_PASSPHRASE: &str = "another fixed test passphrase";
const OPERATOR_SEED: u8 = 21;
const BUNDLE_SEED: u8 = 22;
const SECOND_BUNDLE_SEED: u8 = 23;
const VALID_THROUGH: &str = "9999-12-31T23:59:59Z";
const DEADLINE: Duration = Duration::from_mins(1);

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    /// What the terminal of the process showed.
    terminal: String,
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public_hex(seed: u8) -> String {
    hex(&key(seed).verifying_key().to_bytes())
}

fn encrypted(seed: u8) -> TestResult<String> {
    Ok(encrypted_key_file_v1(&key(seed), PASSPHRASE)?.to_string())
}

/// A prompt that returns `answers` in turn and fails when they run out.
fn answering<'a>(
    answers: &'a [&'a str],
) -> impl FnMut(&str) -> std::io::Result<zeroize::Zeroizing<String>> + 'a {
    let mut left = answers.iter();
    move |_| {
        left.next()
            .map(|answer| zeroize::Zeroizing::new((*answer).to_owned()))
            .ok_or_else(|| std::io::Error::other("no more answers"))
    }
}

fn opened(text: &[u8], passphrase: &str) -> Result<SigningKey, OwnerKeyErrorV1> {
    let answers = [passphrase];
    let mut ask = answering(&answers);
    open_key_file_v1(text, &mut ask)
}

/// Run the binary with no controlling terminal, so that no passphrase can be read.
fn without_terminal(sandbox: &Sandbox, arguments: &[&str], stdin: &str) -> TestResult<Run> {
    let mut child = Command::new("setsid")
        .args(["-w", BIN])
        .args(arguments)
        .env("PASSPHRASE", PASSPHRASE)
        .current_dir(&sandbox.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // The process may exit before it reads this, which breaks the pipe.
    drop(
        child
            .stdin
            .take()
            .ok_or("no stdin")?
            .write_all(stdin.as_bytes()),
    );
    let output = child.wait_with_output()?;
    Ok(Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout)?,
        stderr: String::from_utf8(output.stderr)?,
        terminal: String::new(),
    })
}

/// Collect what the terminal shows until `done` or until the process has closed it.
fn read_terminal(
    screen: &Receiver<Vec<u8>>,
    shown: &mut Vec<u8>,
    done: impl Fn(&[u8]) -> bool,
) -> TestResult {
    while !done(shown) {
        match screen.recv_timeout(DEADLINE) {
            Ok(chunk) => shown.extend(chunk),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(timeout) => return Err(timeout.into()),
        }
    }
    Ok(())
}

fn prompts(shown: &[u8]) -> usize {
    String::from_utf8_lossy(shown)
        .matches("assphrase: ")
        .count()
}

/// Run `program` with a new terminal as its controlling one and type each of `answers` at the
/// next passphrase prompt, once the terminal no longer echoes.
fn on_terminal_of(
    sandbox: &Sandbox,
    program: &str,
    arguments: &[&str],
    answers: &[&str],
) -> TestResult<Run> {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let slave = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let master = fs::File::from(master);
    let child = Command::new("setsid")
        .args(["-w", "-c", program])
        .args(arguments)
        .current_dir(&sandbox.root)
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut reader = master.try_clone()?;
    let (send, screen) = channel();
    std::thread::spawn(move || {
        let mut buffer = [0; 256];
        // The read fails once the process has closed the terminal.
        while let Ok(count @ 1..) = reader.read(&mut buffer) {
            if send.send(buffer[..count].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut shown = Vec::new();
    for (index, answer) in answers.iter().enumerate() {
        read_terminal(&screen, &mut shown, |shown| prompts(shown) > index)?;
        let deadline = Instant::now() + DEADLINE;
        while tcgetattr(&master)?.local_modes.contains(LocalModes::ECHO) {
            if Instant::now() > deadline {
                return Err("the terminal still echoes".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        (&master).write_all(format!("{answer}\n").as_bytes())?;
    }
    read_terminal(&screen, &mut shown, |_| false)?;
    let output = child.wait_with_output()?;
    Ok(Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout)?,
        stderr: String::from_utf8(output.stderr)?,
        terminal: String::from_utf8_lossy(&shown).into_owned(),
    })
}

fn on_terminal(sandbox: &Sandbox, arguments: &[&str], answers: &[&str]) -> TestResult<Run> {
    on_terminal_of(sandbox, BIN, arguments, answers)
}

/// Neither the terminal nor the output shows a passphrase.
fn shows_no_passphrase(run: &Run) {
    for text in [&run.terminal, &run.stdout, &run.stderr] {
        assert!(!text.contains(PASSPHRASE), "{text}");
        assert!(!text.contains(OTHER_PASSPHRASE), "{text}");
    }
}

fn refused(run: &Run, stderr: &str) {
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, stderr);
    shows_no_passphrase(run);
}

fn succeeded(run: &Run) {
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    shows_no_passphrase(run);
}

fn names(sandbox: &Sandbox) -> TestResult<Vec<String>> {
    let mut names = fs::read_dir(&sandbox.root)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}

#[test]
fn a_generated_key_file_is_private_encrypted_and_names_its_public_key() -> TestResult {
    let sandbox = Sandbox::new()?;
    let answers = [PASSPHRASE, PASSPHRASE];
    let made = on_terminal(&sandbox, &["generate-key", "--out", "a.pem"], &answers)?;
    succeeded(&made);
    assert!(made.terminal.contains("New passphrase: "));
    assert!(made.terminal.contains("Repeat the new passphrase: "));
    let text = fs::read_to_string(sandbox.path("a.pem"))?;
    let public = hex(&opened(text.as_bytes(), PASSPHRASE)?
        .verifying_key()
        .to_bytes());
    assert_eq!(made.stdout, format!("public-key {public}\n"));
    assert!(text.starts_with(&format!(
        "public-key {public}\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    )));
    assert!(!text.contains(PASSPHRASE));
    let permissions = fs::metadata(sandbox.path("a.pem"))?.permissions().mode();
    assert_eq!(permissions & 0o777, 0o600);

    let printed = on_terminal(&sandbox, &["public-key", "--key", "a.pem"], &[PASSPHRASE])?;
    succeeded(&printed);
    assert!(printed.terminal.contains("Passphrase: "));
    assert_eq!(printed.stdout, made.stdout);

    let other = on_terminal(&sandbox, &["generate-key", "--out", "b.pem"], &answers)?;
    succeeded(&other);
    assert_ne!(other.stdout, made.stdout);
    assert_eq!(names(&sandbox)?, ["a.pem", "b.pem"]);
    Ok(())
}

#[test]
fn a_key_file_is_private_under_a_permissive_umask() -> TestResult {
    let sandbox = Sandbox::new()?;
    let script = "umask 000 && exec \"$0\" generate-key --out key.pem";
    let made = on_terminal_of(
        &sandbox,
        "sh",
        &["-c", script, BIN],
        &[PASSPHRASE, PASSPHRASE],
    )?;
    succeeded(&made);
    let permissions = fs::metadata(sandbox.path("key.pem"))?.permissions().mode();
    assert_eq!(permissions & 0o777, 0o600);
    Ok(())
}

#[test]
fn a_new_passphrase_is_typed_twice_alike_and_is_not_empty() -> TestResult {
    let sandbox = Sandbox::new()?;
    let arguments = ["generate-key", "--out", "key.pem"];
    refused(
        &on_terminal(&sandbox, &arguments, &[PASSPHRASE, OTHER_PASSPHRASE])?,
        "refused: the two passphrases differ\n",
    );
    refused(
        &on_terminal(&sandbox, &arguments, &[""])?,
        "refused: the passphrase is empty\n",
    );
    let nowhere = without_terminal(&sandbox, &["generate-key"], "")?;
    assert_eq!(nowhere.code, Some(2));
    assert_eq!(nowhere.stderr, "usage: --out is required exactly once\n");
    assert_eq!(names(&sandbox)?, Vec::<String>::new());
    Ok(())
}

#[test]
fn a_passphrase_comes_from_a_terminal_only() -> TestResult {
    let sandbox = Sandbox::new()?;
    fs::write(sandbox.path("key.pem"), encrypted(BUNDLE_SEED)?)?;
    let typed = format!("{PASSPHRASE}\n{PASSPHRASE}\n");
    for (arguments, prefix) in [
        (
            &["generate-key", "--out", "new.pem"],
            "refused: cannot read the passphrase: ",
        ),
        (
            &["public-key", "--key", "key.pem"],
            "refused: --key: cannot read the passphrase: ",
        ),
    ] {
        let run = without_terminal(&sandbox, arguments, &typed)?;
        assert_eq!(run.code, Some(1));
        assert!(run.stderr.starts_with(prefix), "{}", run.stderr);
        shows_no_passphrase(&run);
    }
    let flagged = without_terminal(
        &sandbox,
        &["public-key", "--passphrase", PASSPHRASE],
        &typed,
    )?;
    assert_eq!(flagged.code, Some(2));
    assert_eq!(flagged.stderr, "usage: unknown flag\n");
    assert_eq!(names(&sandbox)?, ["key.pem"]);
    Ok(())
}

fn bundle() -> LocalErasureBundleV1 {
    let reference = |byte: u8| ErasureReferenceV1::from_digest([byte; 32]);
    let signer = key(9).verifying_key().to_bytes();
    LocalErasureBundleV1 {
        tps1: reference(1),
        store_identity: reference(2),
        authority_registry_digest: reference(3),
        host_timelines: Vec::new(),
        policy: reference(4),
        owners: Vec::new(),
        execution_binding: LocalErasureExecutionBindingV1 {
            executor_id: "executor".to_owned(),
            executor_version_digest: reference(5),
        },
        signer_identity: LocalErasureSignerIdentityV1 {
            owner_id: b"signer".to_vec(),
            epoch: 1,
        },
        signer_public_key: signer,
        signer_key_id: local_erasure_signer_key_id_v1(&signer),
        issued_by: "erasure-bundle/vm1".to_owned(),
        expiry: 0,
    }
}

const SIGN: [&str; 7] = [
    "sign-erasure-bundle",
    "--bundle",
    "bundle.elb1",
    "--key",
    "key.pem",
    "--out",
    "bundle.elb1s",
];

/// What `sign-erasure-bundle` shows of [`bundle`] before it asks for the passphrase.
fn shown() -> String {
    format!(
        "issued_by erasure-bundle/vm1\nsigner_key_id {}\nstore_identity {}\n\
         expiry 0 (Unix seconds; 0 never expires)\n",
        local_erasure_signer_key_id_v1(&key(9).verifying_key().to_bytes()),
        hex(&[2; 32])
    )
}

#[test]
fn an_erasure_bundle_is_signed_with_an_encrypted_key() -> TestResult {
    let sandbox = Sandbox::new()?;
    fs::write(sandbox.path("bundle.elb1"), bundle().to_canonical_cbor()?)?;
    fs::write(sandbox.path("key.pem"), encrypted(BUNDLE_SEED)?)?;
    // What is signed is shown although no passphrase can be asked for.
    let unasked = without_terminal(&sandbox, &SIGN, "")?;
    let expected = format!("{}refused: --key: cannot read the passphrase: ", shown());
    assert_eq!(unasked.code, Some(1));
    assert!(unasked.stderr.starts_with(&expected), "{}", unasked.stderr);

    let signed = on_terminal(&sandbox, &SIGN, &[PASSPHRASE])?;
    succeeded(&signed);
    assert_eq!(signed.stderr, shown());
    assert_eq!(
        signed.stdout,
        format!("signed erasure-bundle/vm1 {}\n", public_hex(BUNDLE_SEED))
    );
    let bytes = fs::read(sandbox.path("bundle.elb1s"))?;
    assert_eq!(bytes, sign_erasure_bundle_v1(&bundle(), &key(BUNDLE_SEED))?);
    let signature = LocalErasureBundleSignatureV1::from_canonical_cbor(&bytes)?;
    assert_eq!(signature.bundle, bundle().reference()?);
    key(BUNDLE_SEED).verifying_key().verify(
        &local_erasure_bundle_signing_message_v1(signature.bundle)?,
        &Signature::from_bytes(&signature.admin_signature),
    )?;

    // An existing output is refused before the passphrase is asked for.
    let again = without_terminal(&sandbox, &SIGN, "")?;
    refused(
        &again,
        "refused: cannot write bundle.elb1s: it already exists\n",
    );
    assert_eq!(fs::read(sandbox.path("bundle.elb1s"))?, bytes);
    Ok(())
}

#[test]
fn a_bundle_or_key_that_cannot_be_used_leaves_no_signature() -> TestResult {
    let sandbox = Sandbox::new()?;
    let elb1 = bundle().to_canonical_cbor()?;
    fs::write(sandbox.path("bundle.elb1"), &elb1)?;
    let good = encrypted(BUNDLE_SEED)?;
    let (line, pem) = good.split_once('\n').ok_or("no first line")?;
    fs::write(sandbox.path("key.pem"), &good)?;
    let damaged = "refused: --key: wrong passphrase or damaged key file\n";
    refused(
        &on_terminal(&sandbox, &SIGN, &[OTHER_PASSPHRASE])?,
        &format!("{}{damaged}", shown()),
    );

    let plain = KeypairBytes {
        secret_key: [BUNDLE_SEED; 32],
        public_key: None,
    }
    .to_pkcs8_der()?;
    let unencrypted = plain.to_pem("PRIVATE KEY", LineEnding::LF)?;
    let mislabelled = plain.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)?;
    let mislabelled = format!("{line}\n{}", mislabelled.as_str());
    let not_encrypted = "refused: --key: not an encrypted private key file\n";
    let unnamed =
        "refused: --key: the key file has no `public-key <hex>` line before its encrypted key\n";
    let seed = format!("{}\n", hex(&[BUNDLE_SEED; 32]));
    for (text, stderr) in [
        (unencrypted.as_str(), not_encrypted),
        (seed.as_str(), not_encrypted),
        (pem, unnamed),
        (mislabelled.as_str(), damaged),
        (&good[..good.len() / 2], damaged),
    ] {
        fs::write(sandbox.path("key.pem"), text)?;
        // Each is refused before a passphrase is asked for.
        refused(
            &without_terminal(&sandbox, &SIGN, "")?,
            &format!("{}{stderr}", shown()),
        );
    }

    fs::write(sandbox.path("key.pem"), &good)?;
    fs::write(sandbox.path("bundle.elb1"), b"not an ELB1")?;
    refused(
        &without_terminal(&sandbox, &SIGN, "")?,
        "refused: --bundle is not a canonical ELB1\n",
    );
    fs::write(sandbox.path("bundle.elb1"), vec![0; 64 * 1024 + 1])?;
    refused(
        &without_terminal(&sandbox, &SIGN, "")?,
        "refused: bundle.elb1 is larger than 65536 bytes\n",
    );
    fs::remove_file(sandbox.path("bundle.elb1"))?;
    let missing = without_terminal(&sandbox, &SIGN, "")?;
    assert!(missing
        .stderr
        .starts_with("refused: cannot read bundle.elb1: "));
    fs::write(sandbox.path("bundle.elb1"), &elb1)?;
    fs::remove_file(sandbox.path("key.pem"))?;
    let keyless = without_terminal(&sandbox, &SIGN, "")?;
    let expected = format!("{}refused: cannot read key.pem: ", shown());
    assert!(keyless.stderr.starts_with(&expected), "{}", keyless.stderr);
    for flag in ["--bundle", "--key", "--out"] {
        let at = SIGN
            .iter()
            .position(|argument| *argument == flag)
            .ok_or("no flag")?;
        let mut arguments = SIGN.to_vec();
        arguments.drain(at..at + 2);
        let run = without_terminal(&sandbox, &arguments, "")?;
        assert_eq!(run.code, Some(2));
        assert_eq!(
            run.stderr,
            format!("usage: {flag} is required exactly once\n")
        );
    }
    assert_eq!(names(&sandbox)?, ["bundle.elb1"]);
    Ok(())
}

#[test]
fn a_key_file_opens_only_with_its_passphrase_and_unchanged() -> TestResult {
    let good = encrypted(BUNDLE_SEED)?;
    assert_eq!(
        opened(good.as_bytes(), PASSPHRASE)?.to_bytes(),
        [BUNDLE_SEED; 32]
    );
    assert_ne!(good, encrypted(BUNDLE_SEED)?, "salt and IV are fresh");
    let (line, pem) = good.split_once('\n').ok_or("no first line")?;
    assert_eq!(line, format!("public-key {}", public_hex(BUNDLE_SEED)));
    // As saved on Windows, with CRLF line ends.
    let windows = good.replace('\n', "\r\n");
    assert_eq!(
        opened(windows.as_bytes(), PASSPHRASE)?.to_bytes(),
        [BUNDLE_SEED; 32]
    );

    let damaged = |text: &str| {
        matches!(
            opened(text.as_bytes(), PASSPHRASE),
            Err(OwnerKeyErrorV1::Unopenable)
        )
    };
    // A changed bit in any block of the 64 bytes of ciphertext is refused. One in the second
    // block, at offset 16, still decrypts, to another key.
    let (_, record) = SecretDocument::from_pem(pem)?;
    let start = record.as_bytes().len() - 64;
    for offset in [0, 16, 31, 32, 48, 63] {
        let mut changed = record.as_bytes().to_vec();
        changed[start + offset] ^= 1;
        let changed = SecretDocument::try_from(changed.as_slice())?;
        let changed = changed.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)?;
        assert!(
            damaged(&format!("{line}\n{}", changed.as_str())),
            "{offset}"
        );
    }
    let other = public_hex(OPERATOR_SEED);
    assert!(damaged(&format!("public-key {other}\n{pem}")));
    let unreadable =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n!!!!\n-----END ENCRYPTED PRIVATE KEY-----\n";
    assert!(damaged(&format!("{line}\n{unreadable}")));
    // Damage could open an unnamed file as another key, so none is read.
    for unnamed in [
        pem.to_owned(),
        format!("public-key 12\n{pem}"),
        format!("{other}\n{pem}"),
    ] {
        assert!(matches!(
            opened(unnamed.as_bytes(), PASSPHRASE),
            Err(OwnerKeyErrorV1::NoPublicKeyLine)
        ));
    }
    for unencrypted in [
        b"".as_slice(),
        &[0xff, 0xfe],
        b"-----BEGIN PRIVATE KEY-----\n",
    ] {
        assert!(matches!(
            opened(unencrypted, PASSPHRASE),
            Err(OwnerKeyErrorV1::NotEncrypted)
        ));
    }
    Ok(())
}

/// The key file of [`BUNDLE_SEED`] asking for the key derivation `kdf`.
fn asking(kdf: pbes2::Kdf) -> TestResult<String> {
    let good = encrypted(BUNDLE_SEED)?;
    let (line, pem) = good.split_once('\n').ok_or("no first line")?;
    let (_, record) = SecretDocument::from_pem(pem)?;
    let mut info = EncryptedPrivateKeyInfoRef::try_from(record.as_bytes())?;
    info.encryption_algorithm = pbes2::Parameters {
        kdf,
        encryption: pbes2::EncryptionScheme::Aes256Cbc { iv: [1; 16] },
    }
    .into();
    let changed = SecretDocument::try_from(&info)?;
    let changed = changed.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)?;
    Ok(format!("{line}\n{}", changed.as_str()))
}

fn scrypt_cost(n: u64, r: u16, p: u16) -> TestResult<pbes2::Kdf> {
    Ok(pbes2::Kdf::Scrypt(pbes2::ScryptParams {
        salt: b"sixteen byte salt".as_slice().try_into()?,
        cost_parameter: n,
        block_size: r,
        parallelization: p,
        key_length: None,
    }))
}

/// Why `text` does not open when no passphrase can be had.
fn refusal_unasked(text: &str) -> Option<String> {
    let mut ask = answering(&[]);
    open_key_file_v1(text.as_bytes(), &mut ask)
        .err()
        .map(|error| error.to_string())
}

#[test]
fn a_key_file_may_ask_only_for_a_bounded_scrypt_cost() -> TestResult {
    // The prompt fails, so a cost that is within bounds is not computed.
    let asked = Some("cannot read the passphrase: no more answers".to_owned());
    for (n, r, p) in [
        (1 << 14, 8, 1),
        (1 << 15, 8, 5),
        (1 << 16, 8, 5),
        (1 << 17, 8, 16),
    ] {
        let file = asking(scrypt_cost(n, r, p)?)?;
        assert_eq!(refusal_unasked(&file), asked, "{n} {r} {p}");
    }
    let unopened = Some("wrong passphrase or damaged key file".to_owned());
    for (n, r, p) in [
        (0, 8, 5),
        (1 << 13, 8, 5),
        (20_000, 8, 5),
        (1 << 18, 8, 5),
        (1 << 62, 8, 5),
        (1 << 14, 0, 5),
        (1 << 14, 7, 5),
        (1 << 14, 9, 5),
        (1 << 14, 8, 0),
        (1 << 14, 8, 17),
        (1 << 14, 8, u16::MAX),
    ] {
        let file = asking(scrypt_cost(n, r, p)?)?;
        assert_eq!(refusal_unasked(&file), unopened, "{n} {r} {p}");
    }
    let pbkdf2 =
        pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(2048, b"sixteen byte salt", [1; 16])?;
    assert_eq!(refusal_unasked(&asking(pbkdf2.kdf)?), unopened);
    Ok(())
}

#[test]
fn a_key_file_larger_than_the_limit_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let good = encrypted(BUNDLE_SEED)?;
    let (line, pem) = good.split_once('\n').ok_or("no first line")?;
    // Blank lines before the key fill the file to a length.
    let filled = |length: usize| {
        let blank = "\n".repeat(length - line.len() - pem.len());
        format!("{line}{blank}{pem}")
    };
    assert_eq!(MAX_KEY_FILE_BYTES_V1, 4096);
    let largest = filled(4096);
    assert_eq!(largest.len(), 4096);
    assert!(opened(largest.as_bytes(), PASSPHRASE).is_ok());
    assert!(matches!(
        opened(filled(4097).as_bytes(), PASSPHRASE),
        Err(OwnerKeyErrorV1::TooLarge)
    ));

    let arguments = ["public-key", "--key", "key.pem"];
    fs::write(sandbox.path("key.pem"), &largest)?;
    succeeded(&on_terminal(&sandbox, &arguments, &[PASSPHRASE])?);
    let too_large = "refused: --key: the key file is larger than 4096 bytes\n";
    for text in [filled(4097), "a".repeat(4097)] {
        fs::write(sandbox.path("key.pem"), text)?;
        refused(&without_terminal(&sandbox, &arguments, "")?, too_large);
    }
    // At the limit a file is read whole, and so is a key file whose BEGIN line is damaged.
    let damaged = good.replacen("-----BEGIN", "----BEGIN", 1);
    for text in ["a".repeat(4096), damaged] {
        fs::write(sandbox.path("key.pem"), text)?;
        let run = without_terminal(&sandbox, &arguments, "")?;
        assert_eq!(run.code, Some(2));
        assert_eq!(
            run.stderr,
            "usage: --key is neither an encrypted key file nor 64 lowercase hex digits with an \
             optional final line feed\n"
        );
    }
    Ok(())
}

/// An encrypted key file of an Ed25519 PKCS#8 record that names `public_key`.
fn naming(public_key: [u8; 32]) -> TestResult<String> {
    let plain = KeypairBytes {
        secret_key: [BUNDLE_SEED; 32],
        public_key: Some(PublicKeyBytes(public_key)),
    }
    .to_pkcs8_der()?;
    let cost = scrypt::Params::new(14, 8, 1)?;
    let parameters =
        pbes2::Parameters::generate_scrypt_aes256cbc(cost, b"sixteen byte salt", [1; 16])?;
    let sealed = PrivateKeyInfoRef::try_from(plain.as_bytes())?
        .encrypt_with_params(parameters, PASSPHRASE)?;
    let pem = sealed.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)?;
    let line = format!("public-key {}", public_hex(BUNDLE_SEED));
    Ok(format!("{line}\n{}", pem.as_str()))
}

#[test]
fn a_key_record_with_a_public_key_must_name_its_own() -> TestResult {
    let own = key(BUNDLE_SEED).verifying_key().to_bytes();
    assert!(opened(naming(own)?.as_bytes(), PASSPHRASE).is_ok());
    let other = key(OPERATOR_SEED).verifying_key().to_bytes();
    assert!(matches!(
        opened(naming(other)?.as_bytes(), PASSPHRASE),
        Err(OwnerKeyErrorV1::Unopenable)
    ));
    Ok(())
}

#[test]
fn a_new_passphrase_is_asked_for_twice() -> TestResult {
    let typed = new_passphrase_v1(&mut answering(&[PASSPHRASE, PASSPHRASE]))?;
    assert_eq!(typed.as_str(), PASSPHRASE);
    for (answers, message) in [
        (
            &[PASSPHRASE, OTHER_PASSPHRASE] as &[&str],
            "the two passphrases differ",
        ),
        (&[""], "the passphrase is empty"),
        (&[], "cannot read the passphrase: no more answers"),
        (&[PASSPHRASE], "cannot read the passphrase: no more answers"),
    ] {
        let error = new_passphrase_v1(&mut answering(answers))
            .err()
            .ok_or("a passphrase was accepted")?;
        assert_eq!(error.to_string(), message);
    }
    let good = encrypted(BUNDLE_SEED)?;
    assert!(matches!(
        open_key_file_v1(good.as_bytes(), &mut answering(&[])),
        Err(OwnerKeyErrorV1::Prompt(_))
    ));
    Ok(())
}

/// `openssl` with `arguments`, `input` on its standard input.
fn openssl(sandbox: &Sandbox, arguments: &[&str], input: &str) -> TestResult<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(arguments)
        .current_dir(&sandbox.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(input.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    Ok(output.stdout)
}

#[test]
fn openssl_reads_the_tools_key_files_and_the_tool_none_of_openssls() -> TestResult {
    let sandbox = Sandbox::new()?;
    fs::write(sandbox.path("ours.pem"), encrypted(BUNDLE_SEED)?)?;
    let line = format!("{PASSPHRASE}\n");
    let public = openssl(
        &sandbox,
        &[
            "pkey", "-in", "ours.pem", "-passin", "stdin", "-pubout", "-outform", "DER",
        ],
        &line,
    )?;
    assert!(public.ends_with(&key(BUNDLE_SEED).verifying_key().to_bytes()));

    openssl(
        &sandbox,
        &[
            "genpkey",
            "-algorithm",
            "ed25519",
            "-aes256",
            "-pass",
            "stdin",
            "-out",
            "theirs.pem",
        ],
        &line,
    )?;
    let theirs = fs::read(sandbox.path("theirs.pem"))?;
    assert!(matches!(
        opened(&theirs, PASSPHRASE),
        Err(OwnerKeyErrorV1::NoPublicKeyLine)
    ));
    Ok(())
}

/// The `trust-snapshot` arguments of the record `out`, signed with the operator seed file.
fn snapshot_arguments<'a>(epoch: &'a str, out: &'a str) -> Vec<&'a str> {
    vec![
        "trust-snapshot",
        "--operator-key",
        "operator.seed",
        "--policy-id",
        "owner-trust",
        "--epoch",
        epoch,
        "--valid-through",
        VALID_THROUGH,
        "--out",
        out,
    ]
}

fn operator_sandbox() -> TestResult<Sandbox> {
    let sandbox = Sandbox::new()?;
    fs::write(
        sandbox.path("operator.seed"),
        format!("{}\n", hex(&[OPERATOR_SEED; 32])),
    )?;
    Ok(sandbox)
}

fn bundle_root(name: &str, seed: u8) -> String {
    format!("erasure-bundle/{name}={}", public_hex(seed))
}

fn root(key_id: &str, seed: u8) -> TrustPolicyRootV1 {
    TrustPolicyRootV1 {
        key_id: key_id.to_owned(),
        root_version: 1,
        algorithm: "Ed25519".to_owned(),
        public_key: key(seed).verifying_key().to_bytes(),
    }
}

/// The record `name`, which the operator seed signs.
fn snapshot(sandbox: &Sandbox, name: &str) -> TestResult<TrustPolicySnapshotV1> {
    let record = TrustPolicySnapshotV1::from_canonical_cbor(&fs::read(sandbox.path(name))?)?;
    let operator = key(OPERATOR_SEED).verifying_key().to_bytes();
    record.verify_operator_signature_v1(&operator, "deployment-operator")?;
    Ok(record)
}

fn written(sandbox: &Sandbox, arguments: &[&str]) -> TestResult {
    let run = without_terminal(sandbox, arguments, "")?;
    succeeded(&run);
    assert!(run.stdout.starts_with("written "), "{}", run.stdout);
    Ok(())
}

#[test]
fn the_trust_state_store_takes_a_record_with_bundle_roots_and_its_successors() -> TestResult {
    let sandbox = operator_sandbox()?;
    let (vm1, vm2, vm3) = (
        bundle_root("vm1", BUNDLE_SEED),
        bundle_root("vm2", SECOND_BUNDLE_SEED),
        bundle_root("vm3", 24),
    );
    let mut arguments = snapshot_arguments("1", "e1.tps1");
    arguments.extend(["--bundle-root", &vm2, "--bundle-root", &vm1]);
    written(&sandbox, &arguments)?;
    let genesis = fs::read(sandbox.path("e1.tps1"))?;
    let first = snapshot(&sandbox, "e1.tps1")?;
    let operator = root("deployment-operator", OPERATOR_SEED);
    let roots = vec![
        operator.clone(),
        root("erasure-bundle/vm1", BUNDLE_SEED),
        root("erasure-bundle/vm2", SECOND_BUNDLE_SEED),
    ];
    assert_eq!(first.trust_roots, roots);
    let draft =
        TrustPolicySnapshotV1::from_canonical_cbor(&draft_trust_policy_snapshot_bytes_v1()?)?;
    assert_eq!(first.minimum_versions, draft.minimum_versions);

    let release = || {
        OperatorReleaseTrustV1::new(
            "owner-trust".to_owned(),
            operator.public_key,
            *blake3::hash(&genesis).as_bytes(),
            DeploymentClockV1::Local,
        )
    };
    let state = sandbox.path("trust-state.db");
    DeploymentTrustPolicyRegistryV1::provision_explicit(&state, &release(), &genesis)?;
    let current =
        DeploymentTrustPolicyRegistryV1::open_current(&state, release())?.current_trust_policy()?;
    assert_eq!(current.bytes(), genesis.as_slice());

    let mut arguments = snapshot_arguments("2", "e2.tps1");
    arguments.extend(["--previous", "e1.tps1"]);
    written(&sandbox, &arguments)?;
    assert_eq!(snapshot(&sandbox, "e2.tps1")?.trust_roots, roots);

    // A successor of that successor, which keeps one root as it is and adds another.
    let mut arguments = snapshot_arguments("3", "e3.tps1");
    arguments.extend([
        "--previous",
        "e2.tps1",
        "--bundle-root",
        &vm1,
        "--bundle-root",
        &vm3,
    ]);
    written(&sandbox, &arguments)?;
    let mut extended = roots;
    extended.push(root("erasure-bundle/vm3", 24));
    assert_eq!(snapshot(&sandbox, "e3.tps1")?.trust_roots, extended);

    let profile = draft_execution_profile_bytes_v1("deterministic-local-v1")?;
    let mut registry = DeploymentTrustPolicyRegistryV1::open_current(&state, release())?;
    for name in ["e2.tps1", "e3.tps1"] {
        let successor = fs::read(sandbox.path(name))?;
        registry.with_admitted_epf1(
            &successor,
            GatewayEpf1TrustRequestV1 {
                exact_epf1: &profile,
                signing_key_id: "deployment-operator",
                signing_root_version: 1,
            },
            |_| Ok(()),
        )?;
        assert_eq!(registry.current_trust_policy()?.bytes(), successor);
    }
    Ok(())
}

#[test]
fn a_bundle_root_that_cannot_be_held_is_refused() -> TestResult {
    let sandbox = operator_sandbox()?;
    let vm1 = bundle_root("vm1", BUNDLE_SEED);
    let mut arguments = snapshot_arguments("1", "e1.tps1");
    arguments.extend(["--bundle-root", &vm1]);
    written(&sandbox, &arguments)?;

    let malformed =
        "usage: --bundle-root is not erasure-bundle/NAME=64 hex digits of a public key\n";
    let public = public_hex(BUNDLE_SEED);
    for value in [
        "erasure-bundle/vm1".to_owned(),
        format!("plugin-root/vm1={public}"),
        format!("erasure-bundle/={public}"),
        "erasure-bundle/vm1=12".to_owned(),
        format!("erasure-bundle/vm1={}", hex(&[2; 32])),
    ] {
        let mut arguments = snapshot_arguments("1", "out");
        arguments.extend(["--bundle-root", &value]);
        let run = without_terminal(&sandbox, &arguments, "")?;
        assert_eq!(run.code, Some(2), "{value}");
        assert_eq!(run.stderr, malformed, "{value}");
    }
    let mut twice = snapshot_arguments("1", "out");
    twice.extend(["--bundle-root", &vm1, "--bundle-root", &vm1]);
    let run = without_terminal(&sandbox, &twice, "")?;
    assert_eq!(run.stderr, "usage: --bundle-root names a root twice\n");

    let same_key = bundle_root("vm2", BUNDLE_SEED);
    let operator_key = bundle_root("vm2", OPERATOR_SEED);
    let rekeyed = bundle_root("vm1", SECOND_BUNDLE_SEED);
    let two_keys = "refused: two trust roots hold the same key\n";
    for (epoch, extra, stderr) in [
        (
            "1",
            vec!["--bundle-root", &vm1, "--bundle-root", &same_key],
            two_keys,
        ),
        ("1", vec!["--bundle-root", &operator_key], two_keys),
        (
            "2",
            vec!["--previous", "e1.tps1", "--bundle-root", &rekeyed],
            "refused: --bundle-root erasure-bundle/vm1 has another key in --previous\n",
        ),
    ] {
        let mut arguments = snapshot_arguments(epoch, "out");
        arguments.extend(extra);
        refused(&without_terminal(&sandbox, &arguments, "")?, stderr);
    }
    // The record's own rules still bound the name.
    let upper = format!("erasure-bundle/VM={public}");
    let mut arguments = snapshot_arguments("1", "out");
    arguments.extend(["--bundle-root", &upper]);
    let run = without_terminal(&sandbox, &arguments, "")?;
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(!sandbox.path("out").exists());
    Ok(())
}

/// The `trust-policy` arguments that bind the record `snapshot`.
fn policy_arguments<'a>(snapshot: &'a str, report_key: &'a str, out: &'a str) -> Vec<&'a str> {
    vec![
        "trust-policy",
        "--snapshot",
        snapshot,
        "--operator-key",
        "operator.seed",
        "--report-key",
        report_key,
        "--policy-id",
        "owner-trust",
        "--minimum-protocol-version",
        "1.0.0",
        "--valid-through",
        VALID_THROUGH,
        "--out",
        out,
    ]
}

#[test]
fn a_trust_policy_does_not_bind_a_record_with_a_bundle_root() -> TestResult {
    let sandbox = operator_sandbox()?;
    written(&sandbox, &snapshot_arguments("1", "single.tps1"))?;
    let vm1 = bundle_root("vm1", BUNDLE_SEED);
    let mut arguments = snapshot_arguments("1", "host.tps1");
    arguments.extend(["--bundle-root", &vm1]);
    written(&sandbox, &arguments)?;

    let report_key = public_hex(24);
    written(
        &sandbox,
        &policy_arguments("single.tps1", &report_key, "single.ctp1"),
    )?;
    refused(
        &without_terminal(
            &sandbox,
            &policy_arguments("host.tps1", &report_key, "host.ctp1"),
            "",
        )?,
        "refused: --snapshot breaks the single-root rule\n",
    );
    assert!(!sandbox.path("host.ctp1").exists());
    Ok(())
}

#[test]
fn a_revoked_bundle_root_stays_revoked_and_cannot_be_added() -> TestResult {
    let sandbox = operator_sandbox()?;
    let vm1 = bundle_root("vm1", BUNDLE_SEED);
    let vm2 = bundle_root("vm2", SECOND_BUNDLE_SEED);
    let revoked = "erasure-bundle/vm1";
    let mut arguments = snapshot_arguments("1", "e1.tps1");
    arguments.extend(["--bundle-root", &vm1]);
    written(&sandbox, &arguments)?;
    let mut arguments = snapshot_arguments("2", "e2.tps1");
    arguments.extend([
        "--previous",
        "e1.tps1",
        "--revoked-key-id",
        revoked,
        "--bundle-root",
        &vm2,
    ]);
    written(&sandbox, &arguments)?;
    let mut arguments = snapshot_arguments("3", "e3.tps1");
    arguments.extend(["--previous", "e2.tps1"]);
    written(&sandbox, &arguments)?;
    let roots = vec![
        root("deployment-operator", OPERATOR_SEED),
        root(revoked, BUNDLE_SEED),
        root("erasure-bundle/vm2", SECOND_BUNDLE_SEED),
    ];
    for name in ["e2.tps1", "e3.tps1"] {
        let record = snapshot(&sandbox, name)?;
        assert_eq!(record.revoked_key_ids, [revoked]);
        assert_eq!(record.trust_roots, roots);
    }

    let is_revoked = "refused: --bundle-root erasure-bundle/vm1 is revoked\n";
    let renamed = bundle_root("vm3", BUNDLE_SEED);
    for (epoch, extra, stderr) in [
        (
            "2",
            vec![
                "--previous",
                "e1.tps1",
                "--revoked-key-id",
                revoked,
                "--bundle-root",
                &vm1,
            ],
            is_revoked,
        ),
        (
            "4",
            vec!["--previous", "e3.tps1", "--bundle-root", &vm1],
            is_revoked,
        ),
        (
            "4",
            vec!["--previous", "e3.tps1", "--bundle-root", &renamed],
            "refused: two trust roots hold the same key\n",
        ),
        // A mistyped name, and a first record, which has no root to revoke.
        (
            "4",
            vec![
                "--previous",
                "e3.tps1",
                "--revoked-key-id",
                "erasure-bundle/vm9",
            ],
            "refused: --revoked-key-id erasure-bundle/vm9 names no root of --previous\n",
        ),
        (
            "1",
            vec!["--revoked-key-id", revoked],
            "refused: --revoked-key-id erasure-bundle/vm1 names no root of --previous\n",
        ),
    ] {
        let mut arguments = snapshot_arguments(epoch, "out");
        arguments.extend(extra);
        refused(&without_terminal(&sandbox, &arguments, "")?, stderr);
    }
    for id in ["erasure-bundle/", "erasure-signer/vm1", "erasure-bundle"] {
        let mut arguments = snapshot_arguments("1", "out");
        arguments.extend(["--revoked-key-id", id]);
        let run = without_terminal(&sandbox, &arguments, "")?;
        assert_eq!(run.code, Some(2), "{id}");
        assert_eq!(
            run.stderr,
            "usage: --revoked-key-id is not ckr1- or erasure-signer/ and 64 lowercase hex \
             digits, or erasure-bundle/NAME\n"
        );
    }
    assert!(!sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_record_signed_with_an_encrypted_operator_key_is_the_one_its_seed_signs() -> TestResult {
    let sandbox = operator_sandbox()?;
    fs::write(sandbox.path("operator.pem"), encrypted(OPERATOR_SEED)?)?;
    written(&sandbox, &snapshot_arguments("1", "seed.tps1"))?;
    let mut arguments = snapshot_arguments("1", "pem.tps1");
    arguments[2] = "operator.pem";
    let signed = on_terminal(&sandbox, &arguments, &[PASSPHRASE])?;
    succeeded(&signed);
    assert_eq!(
        fs::read(sandbox.path("pem.tps1"))?,
        fs::read(sandbox.path("seed.tps1"))?
    );

    arguments[10] = "wrong.tps1";
    refused(
        &on_terminal(&sandbox, &arguments, &[OTHER_PASSPHRASE])?,
        "refused: --operator-key: wrong passphrase or damaged key file\n",
    );
    assert!(!sandbox.path("wrong.tps1").exists());
    Ok(())
}
