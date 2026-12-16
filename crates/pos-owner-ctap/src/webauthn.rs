use sha2::{Digest, Sha256};

use crate::cbor::{decode, decode_prefix, Value, Writer};

pub const ORIGIN: &str = "http://localhost:49291";

pub const HMAC_SECRET_OUTPUT_BYTES: usize = 48;

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const AUTH_DATA_PREFIX: usize = 37;
const FLAG_ATTESTED: u8 = 0x40;
const FLAG_EXTENSIONS: u8 = 0x80;
const CREDENTIAL_LENGTH_AT: usize = AUTH_DATA_PREFIX + 16;

#[must_use]
pub fn base64url(bytes: &[u8]) -> String {
    let mut encoded = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let word = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for position in 0..=chunk.len() {
            let index = (word >> (18 - 6 * position)) & 63;
            let index = usize::try_from(index).unwrap_or(0);
            encoded.push(char::from(BASE64URL[index]));
        }
    }
    encoded
}

#[must_use]
pub fn client_data_json(kind: &str, challenge: &[u8; 32]) -> Vec<u8> {
    format!(
        "{{\"type\":\"{kind}\",\"challenge\":\"{}\",\"origin\":\"{ORIGIN}\",\"crossOrigin\":false}}",
        base64url(challenge)
    )
    .into_bytes()
}

#[must_use]
pub fn prf_salt(prf_input: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"WebAuthn PRF")
        .chain_update([0_u8])
        .chain_update(prf_input)
        .finalize()
        .into()
}

#[must_use]
pub fn none_attestation(auth_data: &[u8]) -> Vec<u8> {
    Writer::default()
        .map(3)
        .text("fmt")
        .text("none")
        .text("attStmt")
        .map(0)
        .text("authData")
        .bytes(auth_data)
        .finish()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Created<'a> {
    pub credential_id: &'a [u8],
    pub hmac_secret: bool,
}

fn extensions(auth_data: &[u8], flags: u8, offset: usize) -> Option<Value<'_>> {
    let rest = auth_data.get(offset..)?;
    if flags & FLAG_EXTENSIONS == 0 {
        return rest.is_empty().then_some(Value::Map(Vec::new()));
    }
    decode(rest).filter(|map| matches!(map, Value::Map(_)))
}

#[must_use]
pub fn created(auth_data: &[u8]) -> Option<Created<'_>> {
    let flags = *auth_data
        .get(32)
        .filter(|flags| *flags & FLAG_ATTESTED != 0)?;
    let length = auth_data.get(CREDENTIAL_LENGTH_AT..CREDENTIAL_LENGTH_AT + 2)?;
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    let start = CREDENTIAL_LENGTH_AT + 2;
    let credential_id = auth_data.get(start..start + length)?;
    let (_, key_length) = decode_prefix(auth_data.get(start + length..).unwrap_or_default())?;
    let map = extensions(auth_data, flags, start + length + key_length)?;
    Some(Created {
        credential_id,
        hmac_secret: map.text_key("hmac-secret") == Some(&Value::Bool(true)),
    })
}

#[must_use]
pub fn hmac_secret_output(auth_data: &[u8]) -> Option<&[u8]> {
    let flags = *auth_data
        .get(32)
        .filter(|flags| *flags & FLAG_ATTESTED == 0)?;
    extensions(auth_data, flags, AUTH_DATA_PREFIX)?
        .text_key("hmac-secret")
        .and_then(Value::bytes)
        .filter(|output| output.len() == HMAC_SECRET_OUTPUT_BYTES)
}

#[cfg(test)]
mod tests;
