//! Passphrase-encrypted Ed25519 key files, and the signing of ELB1 records with such a key.
//!
//! A key file is a PKCS#8 `ENCRYPTED PRIVATE KEY` PEM: PBES2 with scrypt (N 2^14, r 8, p 5) and
//! AES-256-CBC, which OpenSSL 3 reads. One line before the PEM, `public-key <hex>`, names the key
//! the file holds. The cipher does not authenticate the file, so that line is what refuses a
//! damaged file that still decrypts, and a file without it is refused. A key file that OpenSSL
//! wrote has no such line and is not read.
//!
//! The scrypt cost a file names is computed only within bounds: N a power of two from 2^14 to
//! 2^17, r 8 and p from 1 to 16.
//!
//! Every passphrase is read through a [`PassphrasePromptV1`] of the caller and is zeroized when
//! dropped.

use crate::{decode_hex_digest, hex_digest};
use ed25519::pkcs8::{EncodePrivateKey as _, KeypairBytes};
use ed25519_dalek::{Signer as _, SigningKey};
use pkcs8::pkcs5::{pbes2, scrypt, EncryptionScheme};
use pkcs8::{EncryptedPrivateKeyInfoRef, LineEnding, PrivateKeyInfoRef, SecretDocument};
use pos_core::{
    local_erasure_bundle_signing_message_v1, ErasureErrorV1, LocalErasureBundleSignatureV1,
    LocalErasureBundleV1,
};
use thiserror::Error;
use zeroize::Zeroizing;

/// The most bytes a key file may hold.
pub const MAX_KEY_FILE_BYTES_V1: usize = 4096;

const PEM_LABEL: &str = "ENCRYPTED PRIVATE KEY";
const PEM_BEGIN: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const PUBLIC_KEY_LINE: &str = "public-key ";
// 16 MiB of memory, below the 32 MiB that OpenSSL allows scrypt by default.
const SCRYPT_LOG_N: u8 = 14;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 5;
const SCRYPT_MAX_P: u16 = 16;

/// Shows the prompt it is given and returns the passphrase typed at it.
pub type PassphrasePromptV1<'a> = dyn FnMut(&str) -> std::io::Result<Zeroizing<String>> + 'a;

/// Why a key file could not be written or read.
#[derive(Debug, Error)]
pub enum OwnerKeyErrorV1 {
    /// The prompt returned no passphrase.
    #[error("cannot read the passphrase: {0}")]
    Prompt(#[from] std::io::Error),
    /// A new passphrase has no characters.
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    /// A new passphrase was not typed the same way twice.
    #[error("the two passphrases differ")]
    PassphraseMismatch,
    /// The file is longer than [`MAX_KEY_FILE_BYTES_V1`].
    #[error("the key file is larger than {} bytes", MAX_KEY_FILE_BYTES_V1)]
    TooLarge,
    /// The encrypted key is not preceded by the line that names its public key.
    #[error("the key file has no `public-key <hex>` line before its encrypted key")]
    NoPublicKeyLine,
    /// The file holds no encrypted private key.
    #[error("not an encrypted private key file")]
    NotEncrypted,
    /// The passphrase does not open the file, the file is damaged or it asks for a key
    /// derivation that is not this tool's.
    #[error("wrong passphrase or damaged key file")]
    Unopenable,
    /// No random bytes or no encryption could be had.
    #[error("the key cannot be encrypted")]
    Unsealable,
}

/// Asks for a new passphrase twice.
///
/// # Errors
/// Returns a refusal for a failed prompt, an empty passphrase or two that differ.
pub fn new_passphrase_v1(
    ask: &mut PassphrasePromptV1<'_>,
) -> Result<Zeroizing<String>, OwnerKeyErrorV1> {
    let first = ask("New passphrase: ")?;
    if first.is_empty() {
        return Err(OwnerKeyErrorV1::EmptyPassphrase);
    }
    let second = ask("Repeat the new passphrase: ")?;
    if *first == *second {
        Ok(first)
    } else {
        Err(OwnerKeyErrorV1::PassphraseMismatch)
    }
}

/// The text of a key file that holds `key` encrypted under `passphrase`.
///
/// # Errors
/// Returns [`OwnerKeyErrorV1::Unsealable`] when no random salt or no encryption can be had.
pub fn encrypted_key_file_v1(
    key: &SigningKey,
    passphrase: &str,
) -> Result<Zeroizing<String>, OwnerKeyErrorV1> {
    let keypair = KeypairBytes {
        secret_key: key.to_bytes(),
        // PKCS#8 version 1: OpenSSL 3.0 reads no Ed25519 version 2 key.
        public_key: None,
    };
    random_block()
        .zip(random_block())
        .and_then(|(salt, iv)| sealed_pem(&keypair, passphrase, &salt, iv))
        .map(|pem| {
            let public_key = hex_digest(&key.verifying_key().to_bytes());
            Zeroizing::new(format!("{PUBLIC_KEY_LINE}{public_key}\n{}", pem.as_str()))
        })
        .ok_or(OwnerKeyErrorV1::Unsealable)
}

/// 16 bytes from the operating system's random source.
fn random_block() -> Option<[u8; 16]> {
    getrandom::u64()
        .ok()
        .zip(getrandom::u64().ok())
        .and_then(|words| {
            <[u64; 2]>::from(words)
                .map(u64::to_ne_bytes)
                .as_flattened()
                .try_into()
                .ok()
        })
}

fn sealed_pem(
    keypair: &KeypairBytes,
    passphrase: &str,
    salt: &[u8],
    iv: [u8; 16],
) -> Option<Zeroizing<String>> {
    scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P)
        .ok()
        .and_then(|cost| pbes2::Parameters::generate_scrypt_aes256cbc(cost, salt, iv).ok())
        .zip(keypair.to_pkcs8_der().ok())
        .and_then(|(parameters, plain)| {
            PrivateKeyInfoRef::try_from(plain.as_bytes())
                .and_then(|info| info.encrypt_with_params(parameters, passphrase))
                .ok()
        })
        .and_then(|sealed| sealed.to_pem(PEM_LABEL, LineEnding::LF).ok())
}

/// The key of the encrypted key file `file`, opened with the passphrase `ask` returns.
///
/// The passphrase is asked for only once the file has been read as an encrypted private key whose
/// cost is within bounds.
///
/// # Errors
/// Returns a refusal for a file that is too large, holds no encrypted private key or lacks its
/// public key line, a failed prompt, a wrong passphrase or a damaged file.
pub fn open_key_file_v1(
    file: &[u8],
    ask: &mut PassphrasePromptV1<'_>,
) -> Result<SigningKey, OwnerKeyErrorV1> {
    if file.len() > MAX_KEY_FILE_BYTES_V1 {
        return Err(OwnerKeyErrorV1::TooLarge);
    }
    let (preamble, pem) = std::str::from_utf8(file)
        .ok()
        .and_then(|text| text.find(PEM_BEGIN).map(|start| text.split_at(start)))
        .ok_or(OwnerKeyErrorV1::NotEncrypted)?;
    let named = named_public_key(preamble)?;
    let (_, document) = SecretDocument::from_pem(pem).map_err(unopenable)?;
    let sealed = EncryptedPrivateKeyInfoRef::try_from(document.as_bytes())
        .ok()
        .filter(|sealed| is_bounded_scrypt(&sealed.encryption_algorithm))
        .ok_or(OwnerKeyErrorV1::Unopenable)?;
    let passphrase = ask("Passphrase: ")?;
    sealed
        .decrypt(passphrase.as_bytes())
        .ok()
        .and_then(|plain| signing_key(&plain))
        .filter(|key| named == key.verifying_key().to_bytes())
        .ok_or(OwnerKeyErrorV1::Unopenable)
}

fn unopenable<E>(_: E) -> OwnerKeyErrorV1 {
    OwnerKeyErrorV1::Unopenable
}

/// Whether `scheme` is PBES2 with scrypt at a cost this side of the bounds, so that computing it
/// neither fails nor takes the memory or time of the machine.
fn is_bounded_scrypt(scheme: &EncryptionScheme) -> bool {
    scheme
        .pbes2()
        .and_then(|parameters| parameters.kdf.scrypt())
        .is_some_and(|cost| {
            matches!(cost.cost_parameter, 0x4000 | 0x8000 | 0x1_0000 | 0x2_0000)
                && u32::from(cost.block_size) == SCRYPT_R
                && (1..=SCRYPT_MAX_P).contains(&cost.parallelization)
        })
}

/// The public key the line before the PEM names.
fn named_public_key(preamble: &str) -> Result<[u8; 32], OwnerKeyErrorV1> {
    preamble
        .trim_end()
        .strip_prefix(PUBLIC_KEY_LINE)
        .and_then(decode_hex_digest)
        .ok_or(OwnerKeyErrorV1::NoPublicKeyLine)
}

fn signing_key(plain: &SecretDocument) -> Option<SigningKey> {
    PrivateKeyInfoRef::try_from(plain.as_bytes())
        .and_then(KeypairBytes::try_from)
        .and_then(SigningKey::try_from)
        .ok()
}

/// The canonical ELB1S record in which `key` signs `bundle`.
///
/// # Errors
/// Returns the canonical encoding error.
pub fn sign_erasure_bundle_v1(
    bundle: &LocalErasureBundleV1,
    key: &SigningKey,
) -> Result<Vec<u8>, ErasureErrorV1> {
    bundle.reference().and_then(|reference| {
        local_erasure_bundle_signing_message_v1(reference).and_then(|message| {
            LocalErasureBundleSignatureV1 {
                bundle: reference,
                admin_signature: key.sign(&message).to_bytes(),
            }
            .to_canonical_cbor()
        })
    })
}
