use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
use aes_gcm_siv::Aes256GcmSiv;
use hkdf::Hkdf;
use pos_core::KeyRoleV1;
use sha2::Sha256;
use zeroize::Zeroizing;

pub(crate) const VERSION: u64 = 1;
pub(crate) const ROLE: u8 = KeyRoleV1::SubjectDataEncryption.code();

pub(crate) fn head(output: &mut Vec<u8>, major: u8, value: u64) {
    // The major type occupies the top three bits and the additional
    // information the low five, so adding them composes the initial byte.
    let bytes = value.to_be_bytes();
    let tag = major << 5;
    match value {
        0..=23 => output.push(tag + bytes[7]),
        24..=0xff => output.extend_from_slice(&[tag + 24, bytes[7]]),
        0x100..=0xffff => {
            output.push(tag + 25);
            output.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            output.push(tag + 26);
            output.extend_from_slice(&bytes[4..]);
        }
        _ => {
            output.push(tag + 27);
            output.extend_from_slice(&bytes);
        }
    }
}

pub(crate) fn unsigned(output: &mut Vec<u8>, value: u64) {
    head(output, 0, value);
}

pub(crate) fn byte_string(output: &mut Vec<u8>, bytes: &[u8]) {
    head(output, 2, bytes.len() as u64);
    output.extend_from_slice(bytes);
}

pub(crate) fn text(output: &mut Vec<u8>, value: &str) {
    head(output, 3, value.len() as u64);
    output.extend_from_slice(value.as_bytes());
}

pub(crate) fn float(output: &mut Vec<u8>, value: f64) {
    let (initial, width, argument) = crate::strict_cbor::shortest_float(value);
    output.push(initial);
    output.extend_from_slice(&argument.to_be_bytes()[8 - width..]);
}

pub(crate) fn hkdf_sha256(
    ikm: &[u8; 32],
    salt: &[u8; 32],
    label: &[u8],
    context: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    let mut okm = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand_multi_info(&[label, context], okm.as_mut_slice())
        .ok()
        .map(|()| okm)
}

pub(crate) fn aes_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    buffer: &mut [u8],
) -> Option<[u8; 16]> {
    Aes256Gcm::new(key.into())
        .encrypt_inout_detached(nonce.into(), associated_data, buffer.into())
        .ok()
        .map(Into::into)
}

pub(crate) fn aes_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    Aes256Gcm::new(key.into())
        .decrypt_inout_detached(nonce.into(), associated_data, buffer.into(), tag.into())
        .is_ok()
}

pub(crate) fn aes_gcm_siv_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    buffer: &mut [u8],
) -> Option<[u8; 16]> {
    Aes256GcmSiv::new(key.into())
        .encrypt_inout_detached(nonce.into(), associated_data, buffer.into())
        .ok()
        .map(Into::into)
}

pub(crate) fn aes_gcm_siv_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    Aes256GcmSiv::new(key.into())
        .decrypt_inout_detached(nonce.into(), associated_data, buffer.into(), tag.into())
        .is_ok()
}
