//! The Local Fork admission credentials that the systemd check of the serve
//! units loads are the ones these public test seeds give.

use std::error::Error;
use std::fmt::Write as _;

use ciborium::value::Value;
use pos_core::fork_authentication::{
    ForkAuthenticationAdapterPolicyV1, ForkAuthenticationPolicyV1, LocalAccountBindingV1,
    LocalAccountRegistryV1,
};
use pos_core::{
    ForkClassifierSourceInputV1, ForkClassifierSourceV1, Hash, OwnerIdV1, PrincipalRefV1,
};
use pos_crypto::fork_authentication::ForkAuthenticationAdapterSigningKeyV1;

const ADAPTER: &str = "local-unix";
const ADAPTER_SEED: [u8; 32] = [7; 32];
const HOST_SEED: [u8; 32] = [8; 32];
const REGISTRAR: &str = "piglor-gateway.local-fork-classifier/v1";
/// The file the systemd check reads: the two user ids and each credential in
/// hexadecimal.
const COMMITTED: &str = include_str!("vectors/fork-admission-drill.json");

/// The name of a credential file and the fields it encodes.
type Credential = (&'static str, Vec<Value>);

/// The three credentials for the accounts `client` and `service`.
fn credentials(client: u32, service: u32) -> Result<[Credential; 3], Box<dyn Error>> {
    let principal = PrincipalRefV1::try_new([9; 16], "unix.test")?;
    let binding = LocalAccountBindingV1 {
        uid: client,
        principal: principal.clone(),
        owner: OwnerIdV1::from_static("owner"),
    };
    let registry = LocalAccountRegistryV1::new(ADAPTER.to_owned(), 2, vec![binding], service)?;
    let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed(ADAPTER_SEED)?;
    let policy = ForkAuthenticationPolicyV1::new(vec![ForkAuthenticationAdapterPolicyV1 {
        adapter_id: ADAPTER.to_owned(),
        verifying_key: adapter.public_key(),
        minimum_assurance: 2,
        registry_bindings: vec![registry.digest()?],
    }])?;
    let source = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
        room_revision_descriptor_hash: Hash::from_bytes([7; 32]),
        registrar_identifier: REGISTRAR.to_owned(),
        routes: Vec::new(),
    })?;

    let text = |value: &str| Value::Text(value.to_owned());
    let number = |value: u32| Value::Integer(value.into());
    let bytes = |value: &[u8]| Value::Bytes(value.to_vec());
    let account = Value::Array(vec![
        number(client),
        bytes(principal.encode()?.as_slice()),
        text("owner"),
    ]);
    let facr1 = vec![
        text("FACR1"),
        number(1),
        bytes(&ADAPTER_SEED),
        bytes(&policy.to_canonical_cbor()?),
        text(ADAPTER),
        number(2),
        Value::Array(vec![account]),
    ];
    let fahk1 = vec![text("FAHK1"), number(1), bytes(&HOST_SEED)];
    let fcp1 = vec![
        text("FCP1"),
        number(1),
        text(REGISTRAR),
        Value::Array(vec![bytes(&source.to_canonical_cbor())]),
    ];
    Ok([
        ("FACR1.cbor", facr1),
        ("FAHK1.cbor", fahk1),
        ("FCP1.cbor", fcp1),
    ])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").ok();
        text
    })
}

#[test]
fn the_committed_drill_credentials_are_current() -> Result<(), Box<dyn Error>> {
    let committed: serde_json::Value = serde_json::from_str(COMMITTED)?;
    let uid = |name: &str| committed[name].as_u64().map(u32::try_from);
    let client = uid("client_uid").ok_or("no client uid")??;
    let service = uid("service_uid").ok_or("no service uid")??;
    for (name, fields) in credentials(client, service)? {
        let mut encoded = Vec::new();
        ciborium::into_writer(&Value::Array(fields), &mut encoded)?;
        assert_eq!(
            committed[name].as_str(),
            Some(hex(&encoded).as_str()),
            "{name}"
        );
    }
    Ok(())
}
