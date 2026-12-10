use super::{core_error, is_frozen};
use pos_core::{ConsentAuthorityErrorV1, CoreError, ErasureHostErrorV1};
use pos_runtime::ConsentSnapshotReadErrorV1 as Refused;

#[test]
fn an_authority_refusal_keeps_its_kind_in_the_store_error() {
    assert!(matches!(
        core_error(Refused::Authority(ConsentAuthorityErrorV1::Busy)),
        CoreError::ConsentAuthority(ConsentAuthorityErrorV1::Busy)
    ));
}

#[test]
fn a_host_or_read_error_maps_as_the_host_error_does() {
    for error in [
        Refused::Host(ErasureHostErrorV1::AccessFrozen),
        Refused::Read(ErasureHostErrorV1::AccessFrozen),
    ] {
        assert!(matches!(core_error(error), CoreError::ErasureAccessFrozen));
    }
}

#[test]
fn only_an_access_frozen_host_or_read_error_is_frozen() {
    let frozen = ErasureHostErrorV1::AccessFrozen;
    assert!(is_frozen::<u8>(&Err(Refused::Host(frozen))));
    assert!(is_frozen::<u8>(&Err(Refused::Read(frozen))));
    assert!(!is_frozen::<u8>(&Err(Refused::Read(
        ErasureHostErrorV1::AdapterFailure
    ))));
    assert!(!is_frozen::<u8>(&Err(Refused::Authority(
        ConsentAuthorityErrorV1::Busy
    ))));
    assert!(!is_frozen(&Ok(1_u8)));
}
