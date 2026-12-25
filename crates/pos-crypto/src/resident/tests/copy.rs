use std::convert::Infallible;

use ciborium::Value;
use pos_core::ResidentHolderV1;
use rand::rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use super::{
    array, at, broken_shared_rules, checking_key, expected_error, hex, recovery_key, to_bytes,
    to_value, vector_file, TestResult, COPY_DIGEST, SIGNING_SEED,
};
use crate::resident::copy::{
    hpke_seal, open_resident_copy_v1, pad, resident_copy_digest_v1, seal_resident_copy_v1,
    seal_with_entropy, seal_with_rng, sign, unpad, verify_resident_copy_v1, DrawnBytes,
    ResidentCopyHeaderV1, MAX_RESIDENT_COPY_BYTES,
};
use crate::resident::key_file::{encode_shared, ResidentSharedPartV1};
use crate::resident::keys::{ResidentRecoveryKeyV1, ResidentSigningSeedV1};
use crate::resident::ResidentErrorV1;

const PUBLIC_RECOVERY_KEY: &str =
    "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f";
const RECOVERY_KEY_ID: &str = "06b8ef218f6e2291a5fd5ec61ce1f7a83d3454f7d23eb04660f7443f79250573";
const CHECKING_KEY: &str = "6ee091fd280a9b68554fa73c588125d47d3425c68a26ba236b4dad90f90a8f92";
const HEADER: &str = "
    8744524b43310183182001030050444444444444444444444444444444440558
    2006b8ef218f6e2291a5fd5ec61ce1f7a83d3454f7d23eb04660f7443f792505
    73";
const ENC: &str = "f5a3baf1f88dc02425911e1ee85e67025ca1e2bb6ad617fa0190925146d45d4b";
const SIGNATURE: &str = "
    ff8cd989723c78646794ac9d409bff17e589188615f1f52d228f0f9a84c2c30c
    dcb0d1b9a605cc7f7d948a557c128d7c3d27a6e45d5c009e270c2b582ab04203";
const LENGTH: usize = 65_722;
/// Where `enc` starts and where the signature's 64 bytes start.
const ENC_AT: usize = 65 + 2;
const SIGNATURE_AT: usize = LENGTH - 64;

/// A generator that gives one byte over and over.
struct Repeated(u8);

impl TryRng for Repeated {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_be_bytes([self.0; 4]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_be_bytes([self.0; 8]))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        destination.fill(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Repeated {}

fn vector_copy() -> Result<Vec<u8>, ResidentErrorV1> {
    seal_with_rng(&vector_file()?, &mut Repeated(0xe1))
}

#[test]
fn the_operating_system_bytes_are_the_key_material() -> TestResult {
    let sealed = seal_with_entropy(&vector_file()?, |bytes| {
        bytes.fill(0xe1);
        Ok(())
    })?;
    assert_eq!(sealed, vector_copy()?);
    Ok(())
}

#[test]
fn the_drawn_bytes_are_handed_out_as_they_are() {
    let mut drawn = DrawnBytes(Zeroizing::new(super::counting_bytes()));
    assert_eq!(drawn.try_next_u32(), Ok(0x0302_0100));
    assert_eq!(drawn.try_next_u64(), Ok(0x0706_0504_0302_0100));
}

#[test]
fn a_copy_without_entropy_is_not_sealed() -> TestResult {
    let sealed = seal_with_entropy(&vector_file()?, |_| Err(getrandom::Error::UNSUPPORTED));
    assert_eq!(sealed, Err(ResidentErrorV1::EntropyUnavailable));
    Ok(())
}

fn open(bytes: &[u8]) -> Result<ResidentSharedPartV1, ResidentErrorV1> {
    open_resident_copy_v1(
        bytes,
        ResidentHolderV1::Gateway,
        checking_key(),
        &recovery_key()?,
    )
}

fn vector_header() -> ResidentCopyHeaderV1 {
    ResidentCopyHeaderV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: [0x44; 16],
        number: 5,
        recovery_key_id: array(RECOVERY_KEY_ID),
    }
}

/// A validly sealed and signed copy of any padded plaintext.
fn forge(header: ResidentCopyHeaderV1, padded: &[u8]) -> Result<Vec<u8>, ResidentErrorV1> {
    let (enc, ciphertext) = hpke_seal(
        header,
        recovery_key()?.public_key(),
        padded,
        &mut Repeated(0xe1),
    )?;
    let seed = ResidentSigningSeedV1::from_bytes(SIGNING_SEED);
    let signing_key = seed.signing_key();
    Ok(sign(header, &enc, &ciphertext, &signing_key))
}

/// Signs changed bytes again, so that only HPKE and the content can tell.
fn resigned(copy: &[u8]) -> Vec<u8> {
    use ed25519_dalek::Signer;

    let mut body = copy[..copy.len() - 66].to_vec();
    body[0] = 0x89;
    let mut message = 33_u32.to_be_bytes().to_vec();
    message.extend_from_slice(b"PiglorOS.ResidentCopySignature.v1");
    message.extend_from_slice(&body);
    let seed = ResidentSigningSeedV1::from_bytes(SIGNING_SEED);
    let signing_key = seed.signing_key();
    let signature = signing_key.sign(&message).to_bytes();
    let mut changed = copy.to_vec();
    changed[SIGNATURE_AT..].copy_from_slice(&signature);
    changed
}

#[test]
fn the_copy_matches_the_published_vector() -> TestResult {
    let public_key = recovery_key()?.public_key();
    assert_eq!(public_key.to_bytes().to_vec(), hex(PUBLIC_RECOVERY_KEY));
    assert_eq!(checking_key().to_bytes().to_vec(), hex(CHECKING_KEY));
    let copy = vector_copy()?;
    assert_eq!(copy.len(), LENGTH);
    assert_eq!(copy[0], 0x8a);
    assert_eq!(copy[1..65], hex(HEADER)[1..]);
    assert_eq!(copy[ENC_AT..ENC_AT + 32], hex(ENC));
    assert_eq!(copy[SIGNATURE_AT..], hex(SIGNATURE));
    assert_eq!(resident_copy_digest_v1(&copy).to_vec(), hex(COPY_DIGEST));
    assert_eq!(resigned(&copy), copy);

    let shared = open(&copy)?;
    assert_eq!(
        encode_shared(&shared),
        encode_shared(&vector_file()?.shared)
    );
    assert_eq!(
        verify_resident_copy_v1(&copy, ResidentHolderV1::Gateway, checking_key())?,
        vector_header()
    );
    assert_eq!(forge(vector_header(), &pad(&encode_shared(&shared)))?, copy);
    Ok(())
}

#[test]
fn each_copy_draws_its_own_key() -> TestResult {
    let file = vector_file()?;
    let first = seal_resident_copy_v1(&file)?;
    assert_ne!(first, seal_resident_copy_v1(&file)?);
    assert!(open(&first).is_ok());
    Ok(())
}

#[test]
fn a_copy_needs_a_valid_file_with_a_backup() -> TestResult {
    let mut without_backup = vector_file()?;
    without_backup.shared.check_code = None;
    without_backup.host.backup = None;
    without_backup.host.confirmed_copy = None;
    without_backup.host.held_keys.clear();
    without_backup.host.check_code_entered = false;
    without_backup.host.receipt = None;
    assert!(without_backup.plaintext().is_ok());
    let mut broken = vector_file()?;
    broken.shared.number = 1;
    for file in [without_backup, broken] {
        assert_eq!(
            seal_resident_copy_v1(&file),
            Err(ResidentErrorV1::InvalidField)
        );
    }
    Ok(())
}

#[test]
fn a_copy_is_bound_to_its_keys_and_holder() -> TestResult {
    let copy = vector_copy()?;
    let other_signer = ResidentSigningSeedV1::from_bytes([0xd2; 32]).checking_key();
    let opened = open_resident_copy_v1(
        &copy,
        ResidentHolderV1::Gateway,
        other_signer,
        &recovery_key()?,
    );
    assert!(matches!(opened, Err(ResidentErrorV1::InvalidSignature)));
    let mut other_bytes = super::counting_bytes();
    other_bytes[0] = 8;
    other_bytes[31] = 0x40;
    let opened = open_resident_copy_v1(
        &copy,
        ResidentHolderV1::Gateway,
        checking_key(),
        &ResidentRecoveryKeyV1::from_bytes(other_bytes)?,
    );
    assert!(matches!(opened, Err(ResidentErrorV1::ContextMismatch)));
    let opened = open_resident_copy_v1(
        &copy,
        ResidentHolderV1::Inference,
        checking_key(),
        &recovery_key()?,
    );
    assert!(matches!(opened, Err(ResidentErrorV1::ContextMismatch)));
    Ok(())
}

/// Every byte of the header, `enc`, the tag and the signature, and one in each
/// 1,024 of the ciphertext.
fn sampled() -> impl Iterator<Item = usize> {
    let ciphertext_at = ENC_AT + 32 + 5;
    let tag_at = SIGNATURE_AT - 2 - 16;
    (0..ciphertext_at)
        .chain((ciphertext_at..tag_at).step_by(1024))
        .chain(tag_at..LENGTH)
}

#[test]
fn every_changed_bit_of_a_copy_is_refused() -> TestResult {
    let copy = vector_copy()?;
    for index in sampled() {
        for bit in [0, 7] {
            let mut changed = copy.clone();
            changed[index] ^= 1 << bit;
            // `enc`, the ciphertext and its tag.
            let sealed = (ENC_AT..ENC_AT + 32).contains(&index)
                || (ENC_AT + 32 + 5..SIGNATURE_AT - 2).contains(&index);
            let read = open(&changed).map(|_| ());
            if sealed || index >= SIGNATURE_AT {
                assert_eq!(
                    read,
                    Err(ResidentErrorV1::InvalidSignature),
                    "byte {index} bit {bit}"
                );
            } else {
                assert!(read.is_err(), "byte {index} bit {bit}");
            }
            if index < SIGNATURE_AT {
                let read = open(&resigned(&changed)).map(|_| ());
                if sealed {
                    assert_eq!(
                        read,
                        Err(ResidentErrorV1::AuthenticationFailed),
                        "signed again, byte {index} bit {bit}"
                    );
                } else {
                    assert!(read.is_err(), "signed again, byte {index} bit {bit}");
                }
            }
        }
    }
    Ok(())
}

#[test]
fn a_header_must_tell_what_the_content_tells() -> TestResult {
    let padded = pad(&encode_shared(&vector_file()?.shared));
    let mut other_file = vector_header();
    other_file.file_id = [0x45; 16];
    let mut other_number = vector_header();
    other_number.number = 6;
    for header in [other_file, other_number] {
        assert!(matches!(
            open(&forge(header, &padded)?),
            Err(ResidentErrorV1::ContextMismatch)
        ));
    }
    let mut other_holder = vector_header();
    other_holder.holder = ResidentHolderV1::Inference;
    let opened = open_resident_copy_v1(
        &forge(other_holder, &padded)?,
        ResidentHolderV1::Inference,
        checking_key(),
        &recovery_key()?,
    );
    assert!(matches!(opened, Err(ResidentErrorV1::ContextMismatch)));
    Ok(())
}

#[test]
fn a_wrong_padding_is_refused() -> TestResult {
    let shared = encode_shared(&vector_file()?.shared);
    let padded = pad(&shared);
    assert_eq!(padded.len(), 65_536);
    let mut longer = padded.to_vec();
    longer.resize(131_072, 0);
    let mut uneven = padded.to_vec();
    uneven.push(0);
    let mut dirty = padded.to_vec();
    dirty[65_535] = 1;
    let mut overlong = padded.to_vec();
    overlong[..8].copy_from_slice(&65_529_u64.to_be_bytes());
    let mut huge = padded.to_vec();
    huge[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    for wrong in [
        longer,
        uneven,
        dirty,
        overlong,
        huge,
        padded[..65_535].to_vec(),
        Vec::new(),
    ] {
        assert!(matches!(
            open(&forge(vector_header(), &wrong)?),
            Err(ResidentErrorV1::InvalidEncoding)
        ));
    }
    Ok(())
}

#[test]
fn a_shared_part_that_exactly_fills_a_block_gets_no_padding() {
    for (length, padded_length) in [(65_528, 65_536), (65_529, 131_072)] {
        let shared = vec![7; length];
        let padded = pad(&shared);
        assert_eq!(padded.len(), padded_length);
        assert_eq!(unpad(&padded), Ok(shared.as_slice()));
    }
}

#[test]
fn a_copy_whose_content_breaks_a_rule_is_refused() -> TestResult {
    let shared = encode_shared(&vector_file()?.shared);
    for (rule, change) in broken_shared_rules() {
        let mut value = to_value(&shared)?;
        change(&mut value)?;
        let copy = forge(vector_header(), &pad(&to_bytes(&value)?))?;
        let read = open(&copy).map(|_| ());
        assert_eq!(read, Err(expected_error(rule)), "{rule}");
    }
    let mut value = to_value(&shared)?;
    *at(&mut value, &[8])? = Value::Null;
    let copy = forge(vector_header(), &pad(&to_bytes(&value)?))?;
    assert!(matches!(open(&copy), Err(ResidentErrorV1::InvalidField)));
    Ok(())
}

#[test]
fn a_copy_of_another_form_is_refused() -> TestResult {
    let verify =
        |bytes: &[u8]| verify_resident_copy_v1(bytes, ResidentHolderV1::Gateway, checking_key());
    let copy = vector_copy()?;
    // Magic, version and each of the three suite ids.
    for (index, error) in [
        (2, ResidentErrorV1::InvalidEncoding),
        (6, ResidentErrorV1::InvalidEncoding),
        (9, ResidentErrorV1::InvalidField),
        (10, ResidentErrorV1::InvalidField),
        (11, ResidentErrorV1::InvalidField),
    ] {
        let mut changed = copy.clone();
        changed[index] ^= 1;
        assert_eq!(verify(&resigned(&changed)), Err(error), "byte {index}");
    }
    // An unknown holder, then a file id of zeros.
    let mut unknown_holder = copy.clone();
    unknown_holder[12] = 2;
    let mut zero_id = copy.clone();
    zero_id[14..30].fill(0);
    for changed in [unknown_holder, zero_id] {
        assert_eq!(
            verify(&resigned(&changed)),
            Err(ResidentErrorV1::InvalidField)
        );
    }
    let mut trailing = copy;
    trailing.push(0);
    assert_eq!(verify(&trailing), Err(ResidentErrorV1::InvalidEncoding));
    for (length, error) in [
        (MAX_RESIDENT_COPY_BYTES, ResidentErrorV1::InvalidEncoding),
        (MAX_RESIDENT_COPY_BYTES + 1, ResidentErrorV1::BoundsExceeded),
    ] {
        assert_eq!(verify(&vec![0; length]), Err(error));
    }
    Ok(())
}
