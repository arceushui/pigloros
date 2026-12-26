use bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
use bech32::{Bech32, Bech32m, Fe32, Hrp};
use pos_core::{ResidentHolderV1, WallTime};

use super::{checking_key, recovery_key, TestResult, T};
use crate::resident::keys::{
    ResidentCheckingKeyV1, ResidentRecoveryKeyV1, ResidentRecoveryPairV1,
    ResidentRecoveryPublicKeyV1, ResidentSigningSeedV1,
};
use crate::resident::text::{
    ResidentCheckCodeTextV1, ResidentNotedTextV1, ResidentNotedV1, ResidentReceiptTextV1,
    ResidentSignerTextV1,
};
use crate::resident::ResidentErrorV1;

const RECEIPT: &str = "pgreceipt1qyqyg3zyg3zyg3zyg3zyg3zyg3zygqqqqqqqqqqqq5qqvegh9zvgqqc0l43nf";
const RECOVERY: &str = "pgrecovery1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur5097gf09wa";
const PUBLIC: &str = "pgpublic1qx85p3ddk68j2cj2ukepf6nk0fhvjnvzn57hkhs66xax703p8q5979qqgdp";
const SIGNER: &str = "pgsigner1qyqxacy3l55q4xmg2486w0zcsyjaglf5yhrg5f46yd45mtvsly9glyss0yv8s";
const CHECK: &str = "pgcheck1qyqqzqsrqszsshz2dx";
const NOTED_LAST: &str = "pgnoted1qyqqz3zyg3zyg3zyg3zyg3zyg3zyg3qqqqqqqqqqqqzsvj49d4";
const NOTED_NOTHING: &str = "pgnoted1qyqqyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqlaqy8c";
const ALPHABET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const fn receipt() -> ResidentReceiptTextV1 {
    ResidentReceiptTextV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: [0x44; 16],
        number: 5,
        time: WallTime::from_micros(T + 3),
    }
}

const fn noted(noted: ResidentNotedV1) -> ResidentNotedTextV1 {
    ResidentNotedTextV1 {
        holder: ResidentHolderV1::Gateway,
        noted,
    }
}

const LAST: ResidentNotedV1 = ResidentNotedV1::Last {
    file_id: [0x44; 16],
    number: 5,
};

type Read = fn(&str) -> Result<(), ResidentErrorV1>;

/// Each published text with the reader of its kind.
fn texts() -> [(&'static str, Read); 7] {
    [
        (RECEIPT, |text| {
            ResidentReceiptTextV1::from_text(text).map(|_| ())
        }),
        (RECOVERY, |text| {
            ResidentRecoveryKeyV1::from_text(text).map(|_| ())
        }),
        (PUBLIC, |text| {
            ResidentRecoveryPublicKeyV1::from_text(text).map(|_| ())
        }),
        (SIGNER, |text| {
            ResidentSignerTextV1::from_text(text).map(|_| ())
        }),
        (CHECK, |text| {
            ResidentCheckCodeTextV1::from_text(text).map(|_| ())
        }),
        (NOTED_LAST, |text| {
            ResidentNotedTextV1::from_text(text).map(|_| ())
        }),
        (NOTED_NOTHING, |text| {
            ResidentNotedTextV1::from_text(text).map(|_| ())
        }),
    ]
}

#[test]
fn the_texts_match_the_published_vectors() -> TestResult {
    assert_eq!(receipt().to_text()?, RECEIPT);
    assert_eq!(ResidentReceiptTextV1::from_text(RECEIPT)?, receipt());

    assert_eq!(recovery_key()?.to_text().as_str(), RECOVERY);
    let read = ResidentRecoveryKeyV1::from_text(RECOVERY)?;
    assert_eq!(read.public_key(), recovery_key()?.public_key());
    assert_eq!(format!("{read:?}"), "ResidentRecoveryKeyV1(<redacted>)");

    let public_key = recovery_key()?.public_key();
    assert_eq!(public_key.to_text(), PUBLIC);
    assert_eq!(ResidentRecoveryPublicKeyV1::from_text(PUBLIC)?, public_key);

    let signer = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key: checking_key(),
    };
    assert_eq!(signer.to_text(), SIGNER);
    assert_eq!(ResidentSignerTextV1::from_text(SIGNER)?, signer);

    let check = ResidentCheckCodeTextV1 {
        holder: ResidentHolderV1::Gateway,
        check_code: [1, 2, 3, 4, 5],
    };
    assert_eq!(check.to_text(), CHECK);
    assert_eq!(
        format!("{check:?}"),
        "ResidentCheckCodeTextV1 { holder: Gateway, check_code: \"<redacted>\" }"
    );
    assert_eq!(ResidentCheckCodeTextV1::from_text(CHECK)?, check);

    for (value, text) in [
        (LAST, NOTED_LAST),
        (ResidentNotedV1::Nothing, NOTED_NOTHING),
    ] {
        assert_eq!(noted(value).to_text()?, text);
        assert_eq!(ResidentNotedTextV1::from_text(text)?, noted(value));
    }
    Ok(())
}

#[test]
fn every_replaced_character_is_refused() {
    for (text, read) in texts() {
        assert_eq!(read(text), Ok(()), "{text}");
        for (index, original) in text.char_indices() {
            for other in ALPHABET.chars().filter(|other| *other != original) {
                let mut changed = text.to_string();
                changed.replace_range(index..=index, other.encode_utf8(&mut [0; 4]));
                assert_eq!(
                    read(&changed),
                    Err(ResidentErrorV1::InvalidText),
                    "{changed}"
                );
            }
        }
    }
}

#[test]
fn only_one_case_and_the_exact_length_are_read() {
    for (text, read) in texts() {
        assert_eq!(read(&text.to_uppercase()), Ok(()), "{text}");
        let mut mixed = text.to_string();
        mixed.replace_range(..1, "P");
        for wrong in [
            mixed,
            format!("{text}q"),
            text[..text.len() - 1].to_string(),
            format!(" {text}"),
            String::new(),
        ] {
            assert_eq!(read(&wrong), Err(ResidentErrorV1::InvalidText), "{wrong}");
        }
    }
}

fn hrp(prefix: &str) -> Result<Hrp, String> {
    Hrp::parse(prefix).map_err(|error| error.to_string())
}

/// The data characters of a text, without its checksum.
fn data_of(text: &str) -> Result<(Hrp, Vec<Fe32>), Box<dyn std::error::Error>> {
    let (prefix, data) = text.split_once('1').ok_or("no separator")?;
    let data = data[..data.len() - 6]
        .chars()
        .map(Fe32::from_char)
        .collect::<Result<_, _>>()
        .map_err(|error| error.to_string())?;
    Ok((hrp(prefix)?, data))
}

fn written<Ck: bech32::Checksum>(hrp: Hrp, data: &[Fe32]) -> String {
    data.iter()
        .copied()
        .with_checksum::<Ck>(&hrp)
        .chars()
        .collect()
}

fn of_bytes(prefix: &str, bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let data: Vec<Fe32> = bytes.iter().copied().bytes_to_fes().collect();
    Ok(written::<Bech32m>(hrp(prefix)?, &data))
}

#[test]
fn another_checksum_prefix_version_or_filling_is_refused() -> TestResult {
    for (text, read) in texts() {
        let (prefix, data) = data_of(text)?;
        assert_eq!(written::<Bech32m>(prefix, &data), text);
        assert_eq!(
            read(&written::<Bech32>(prefix, &data)),
            Err(ResidentErrorV1::InvalidText),
            "Bech32 {text}"
        );
        // A prefix of the same length, so only the prefix differs.
        let other = hrp(&"x".repeat(prefix.len()))?;
        assert_eq!(
            read(&written::<Bech32m>(other, &data)),
            Err(ResidentErrorV1::InvalidText),
            "prefix {text}"
        );
        let mut filled = data.clone();
        let last = filled.pop().ok_or("no data")?;
        filled.push(Fe32::try_from(last.to_u8() | 1).map_err(|error| error.to_string())?);
        assert_eq!(
            read(&written::<Bech32m>(prefix, &filled)),
            Err(ResidentErrorV1::InvalidText),
            "filling {text}"
        );
        let mut versioned = data.clone();
        // The first character holds the top five bits of the version byte.
        versioned[0] = Fe32::P;
        assert_eq!(
            read(&written::<Bech32m>(prefix, &versioned)),
            Err(ResidentErrorV1::InvalidText),
            "version {text}"
        );
    }
    Ok(())
}

#[test]
fn a_receipt_and_a_check_code_refuse_zeros_and_unknown_holders() -> TestResult {
    let mut zero_id = receipt();
    zero_id.file_id = [0; 16];
    let mut zero_number = receipt();
    zero_number.number = 0;
    for wrong in [zero_id, zero_number] {
        assert_eq!(wrong.to_text(), Err(ResidentErrorV1::InvalidField));
    }
    let mut bytes = vec![1, 2];
    bytes.extend_from_slice(&[0x44; 16]);
    bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
    bytes.extend_from_slice(&[0; 8]);
    let unknown = ResidentReceiptTextV1::from_text(&of_bytes("pgreceipt", &bytes)?);
    assert_eq!(unknown, Err(ResidentErrorV1::InvalidField));
    let unknown = ResidentCheckCodeTextV1::from_text(&of_bytes("pgcheck", &[1, 2, 1, 2, 3, 4, 5])?);
    assert_eq!(unknown, Err(ResidentErrorV1::InvalidField));
    Ok(())
}

#[test]
fn a_signer_and_a_noted_text_refuse_an_unknown_holder() -> TestResult {
    let signer = [&[1, 2], checking_key().to_bytes().as_slice()].concat();
    let read = ResidentSignerTextV1::from_text(&of_bytes("pgsigner", &signer)?);
    assert_eq!(read, Err(ResidentErrorV1::InvalidField));
    let noted = [&[1, 2, 0], [0x44; 16].as_slice(), &u64::to_be_bytes(5)].concat();
    let read = ResidentNotedTextV1::from_text(&of_bytes("pgnoted", &noted)?);
    assert_eq!(read, Err(ResidentErrorV1::InvalidField));
    Ok(())
}

#[test]
fn what_the_store_notes_has_zeros_only_where_the_kind_allows() -> TestResult {
    let zero_id = [0; 16];
    let id = [0x44; 16];
    for value in [
        ResidentNotedV1::Earlier {
            file_id: id,
            number: 0,
        },
        ResidentNotedV1::Last {
            file_id: id,
            number: 0,
        },
        ResidentNotedV1::Earlier {
            file_id: id,
            number: 7,
        },
    ] {
        let text = noted(value).to_text()?;
        assert_eq!(ResidentNotedTextV1::from_text(&text)?, noted(value));
    }
    for value in [
        ResidentNotedV1::Earlier {
            file_id: zero_id,
            number: 1,
        },
        ResidentNotedV1::Last {
            file_id: zero_id,
            number: 1,
        },
    ] {
        assert_eq!(noted(value).to_text(), Err(ResidentErrorV1::InvalidField));
    }
    for (kind, file_id, number) in [(2, id, 0), (2, zero_id, 1), (3, id, 1)] {
        let mut bytes = vec![1, 0, kind];
        bytes.extend_from_slice(&file_id);
        bytes.extend_from_slice(&u64::to_be_bytes(number));
        let read = ResidentNotedTextV1::from_text(&of_bytes("pgnoted", &bytes)?);
        assert_eq!(read, Err(ResidentErrorV1::InvalidField), "kind {kind}");
    }
    Ok(())
}

/// The field prime 2^255 - 19 plus `add`, as 32 little-endian bytes.
fn prime_plus(add: i8) -> [u8; 32] {
    let mut bytes = [0xff; 32];
    bytes[0] = 0xed_u8.wrapping_add_signed(add);
    bytes[31] = 0x7f;
    bytes
}

fn small(value: u8) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[0] = value;
    bytes
}

#[test]
fn a_public_recovery_key_must_be_canonical_and_of_high_order() -> TestResult {
    let mut high_bit = small(9);
    high_bit[31] = 0x80;
    let refused = [
        small(0),
        small(1),
        prime_plus(-1),
        prime_plus(0),
        prime_plus(9),
        prime_plus(18),
        high_bit,
    ];
    for bytes in refused {
        let text = of_bytes("pgpublic", &[&[1], bytes.as_slice()].concat())?;
        assert_eq!(
            ResidentRecoveryPublicKeyV1::from_text(&text),
            Err(ResidentErrorV1::InvalidField),
            "{bytes:?}"
        );
    }
    let mut below_in_a_middle_byte = prime_plus(9);
    below_in_a_middle_byte[15] = 0xfe;
    let mut below_in_the_top_byte = prime_plus(9);
    below_in_the_top_byte[31] = 0x3f;
    for bytes in [
        small(9),
        prime_plus(-2),
        below_in_a_middle_byte,
        below_in_the_top_byte,
    ] {
        assert!(ResidentRecoveryPublicKeyV1::from_bytes(bytes).is_ok());
    }
    Ok(())
}

#[test]
fn a_checking_key_must_be_a_strong_canonical_point() -> TestResult {
    // y = 1 is the identity, y = 2 is no point, and y = p + 3 is a point of
    // high order written past the prime.
    for bytes in [small(1), small(2), prime_plus(3)] {
        let text = of_bytes("pgsigner", &[&[1, 0], bytes.as_slice()].concat())?;
        assert_eq!(
            ResidentSignerTextV1::from_text(&text).map(|_| ()),
            Err(ResidentErrorV1::InvalidField),
            "{bytes:?}"
        );
    }
    let key = ResidentSigningSeedV1::from_bytes([7; 32]).checking_key();
    assert_eq!(ResidentCheckingKeyV1::from_bytes(key.to_bytes())?, key);
    Ok(())
}

#[test]
fn the_private_recovery_key_is_taken_only_in_clamped_form() -> TestResult {
    let mut clamped = super::counting_bytes();
    clamped[0] = 0;
    clamped[31] = 0x40;
    assert!(ResidentRecoveryKeyV1::from_bytes(clamped).is_ok());
    for (index, value) in [(0, 1), (0, 2), (0, 4), (31, 0xc0), (31, 0x00)] {
        let mut bytes = clamped;
        bytes[index] = value;
        let text = of_bytes("pgrecovery", &[&[1], bytes.as_slice()].concat())?;
        assert_eq!(
            ResidentRecoveryKeyV1::from_text(&text).map(|_| ()),
            Err(ResidentErrorV1::InvalidField),
            "byte {index} = {value}"
        );
    }
    let seed = ResidentSigningSeedV1::from_bytes([7; 32]);
    assert_eq!(format!("{seed:?}"), "ResidentSigningSeedV1(<redacted>)");
    assert_eq!(ResidentHolderV1::Gateway.code(), 0);
    assert_eq!(ResidentHolderV1::Inference.code(), 1);
    Ok(())
}

#[test]
fn a_new_recovery_pair_gives_its_private_text_and_public_half() -> TestResult {
    // The randomness of the published vectors, which clamping makes their key.
    let counting = ResidentRecoveryPairV1::generate_with(|bytes| {
        bytes.copy_from_slice(&super::counting_bytes());
        Ok(())
    })?;
    assert!(
        counting.private_text.as_str() == RECOVERY,
        "the recovery text differs"
    );
    assert!(
        counting.public_key.to_text() == PUBLIC,
        "the public key differs"
    );
    assert_eq!(
        format!("{counting:?}"),
        "ResidentRecoveryPairV1(<redacted>)"
    );

    // All bits set: clamping has to clear some and keep one.
    let full = ResidentRecoveryPairV1::generate_with(|bytes| {
        bytes.fill(0xff);
        Ok(())
    })?;
    assert!(ResidentRecoveryKeyV1::from_text(&full.private_text).is_ok());

    let first = ResidentRecoveryPairV1::generate()?;
    let second = ResidentRecoveryPairV1::generate()?;
    assert!(
        first.public_key != second.public_key,
        "the public key is the same"
    );
    let typed = ResidentRecoveryKeyV1::from_text(&first.private_text)?;
    assert!(
        typed.public_key() == first.public_key,
        "the public key differs"
    );

    let none = ResidentRecoveryPairV1::generate_with(|_| Err(getrandom::Error::UNSUPPORTED));
    assert_eq!(none.map(|_| ()), Err(ResidentErrorV1::EntropyUnavailable));
    Ok(())
}
