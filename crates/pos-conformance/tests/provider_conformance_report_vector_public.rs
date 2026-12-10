//! The unsigned PCR1 subject the host checker assembles, through the Rust
//! decoder: the committed vector is produced by `scripts/provider_conformance_report.py`,
//! and the decoder accepts it only if the encoding is canonical and the digest
//! is the one the Rust codec computes.

use pos_conformance::pcf1_digest_v1;
use pos_reference::sandbox_provider_protocol::{ProviderConformanceReport, SandboxArchitecture};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const VECTOR: &str = include_str!("vectors/pcr1-unsigned-v1.json");
const CASES: &[u8] = include_bytes!("vectors/provider-cases-v1.json");
const PCF1_DIGEST: &str = include_str!("vectors/pcf1-digest-v1.hex");

fn unhex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return Err("hex text must be ASCII of even length".into());
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn text(value: &Value) -> Result<&str, Box<dyn std::error::Error>> {
    value.as_str().ok_or_else(|| "value is not text".into())
}

fn digest(value: &Value) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = unhex(text(value)?)?;
    Ok(bytes.try_into().map_err(|_| "digest is not 32 bytes")?)
}

fn signed_wrapper(encoding: &[u8], report_digest: [u8; 32]) -> Vec<u8> {
    let mut wrapper = vec![0x83];
    wrapper.extend_from_slice(encoding);
    wrapper.extend_from_slice(&[0x58, 0x20]);
    wrapper.extend_from_slice(&report_digest);
    wrapper.extend_from_slice(&[0x58, 0x40]);
    wrapper.extend_from_slice(&[1; 64]);
    wrapper
}

#[test]
fn the_committed_pcf1_digest_is_the_domain_digest_of_the_committed_cases() {
    let mut preimage = b"PiglorOS.PCF1.Manifest.v1\0".to_vec();
    preimage.extend_from_slice(CASES);
    let expected = *blake3::hash(&preimage).as_bytes();
    assert_eq!(pcf1_digest_v1(CASES), expected);
    assert_eq!(
        PCF1_DIGEST,
        format!("{}\n", blake3::Hash::from(expected).to_hex())
    );
}

#[test]
fn the_python_pcr1_unsigned_vector_decodes_to_its_subject() -> TestResult {
    let vector: Value = serde_json::from_str(VECTOR)?;
    let reports = vector["reports"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    assert_eq!(reports.len(), 2);
    for (report, architecture) in reports
        .iter()
        .zip([SandboxArchitecture::X86_64, SandboxArchitecture::Aarch64])
    {
        let encoding = unhex(text(&report["encoding"])?)?;
        let decoded = ProviderConformanceReport::from_canonical_cbor(&signed_wrapper(
            &encoding,
            digest(&report["report_digest"])?,
        ))?;
        let subject = &report["subject"];
        assert_eq!(decoded.pcf1_digest, pcf1_digest_v1(CASES));
        assert_eq!(decoded.architecture, architecture);
        assert_eq!(decoded.report_digest, digest(&report["report_digest"])?);
        assert_eq!(
            decoded.provider_binary_digest,
            digest(&subject["provider_binary_digest"])?
        );
        assert_eq!(
            decoded.public_contract_digest,
            digest(&subject["public_contract_digest"])?
        );
        assert_eq!(
            decoded.capability_set_digest,
            digest(&subject["capability_set_digest"])?
        );
        assert_eq!(
            decoded.required_hcp1_feature_set_digest,
            digest(&subject["required_hcp1_feature_set_digest"])?
        );
        assert_eq!(
            decoded.tested_hcp1_digest,
            digest(&subject["tested_hcp1_digest"])?
        );
        assert_eq!(
            decoded.conformance_reviewer_key_id,
            text(&vector["reviewer_key_id"])?
        );
    }
    Ok(())
}

#[test]
fn malformed_hex_and_digests_are_errors() {
    for bad in ["abc", "é", "zz"] {
        assert!(unhex(bad).is_err(), "{bad}");
    }
    assert_eq!(unhex("0aff").ok(), Some(vec![0x0a, 0xff]));
    assert!(text(&Value::Null).is_err());
    assert!(digest(&Value::Null).is_err());
    assert!(digest(&Value::from("0a")).is_err());
    assert!(digest(&Value::from("ab".repeat(32))).is_ok());
}
