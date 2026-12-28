//! Writes the Local Fork admission credentials that the systemd check of the
//! serve units loads, under public test seeds. It isn't shipped.
//!
//! `fork_admission_drill_credentials <client-uid> <service-uid> <directory>`
//! writes `FACR1.cbor`, `FAHK1.cbor` and `FCP1.cbor` into the directory.

use std::error::Error;
use std::path::Path;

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

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [client, service, directory] = arguments.as_slice() else {
        return Err(
            "usage: fork_admission_drill_credentials <client-uid> <service-uid> <directory>".into(),
        );
    };
    let principal = PrincipalRefV1::try_new([9; 16], "unix.test")?;
    let binding = LocalAccountBindingV1 {
        uid: client.parse()?,
        principal: principal.clone(),
        owner: OwnerIdV1::from_static("owner"),
    };
    let registry =
        LocalAccountRegistryV1::new(ADAPTER.to_owned(), 2, vec![binding], service.parse()?)?;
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
        number(client.parse()?),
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
    for (name, fields) in [
        ("FACR1.cbor", facr1),
        ("FAHK1.cbor", fahk1),
        ("FCP1.cbor", fcp1),
    ] {
        let mut encoded = Vec::new();
        ciborium::into_writer(&Value::Array(fields), &mut encoded)?;
        std::fs::write(Path::new(directory).join(name), encoded)?;
    }
    Ok(())
}
