use super::*;
use pos_core::{ConsentAuthorityStateV1, ConsentQuarantineCauseV1, ErasureRecoveryLimitsV1};
use pos_store::StoreConfig;

type Check = Result<(), Box<dyn std::error::Error>>;

fn generation(value: u64) -> Result<ConsentLeaseGenerationV1, &'static str> {
    ConsentLeaseGenerationV1::new(value).ok_or("a lease generation is never zero")
}

fn host() -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
}

#[test]
fn a_lease_holder_gets_a_serving_authority_of_its_generation() -> Check {
    let authority = leased_consent_authority(generation(7)?);
    assert_eq!(
        authority.origin(),
        ConsentAuthorityOriginV1::Leased(generation(7)?)
    );
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn the_host_binds_one_leased_permit_and_the_same_one_again() -> Check {
    let mut host = host()?;
    let authority = leased_consent_authority(generation(1)?);
    assert_eq!(bind_leased_consent_authority(&mut host, &authority), Ok(()));
    assert_eq!(bind_leased_consent_authority(&mut host, &authority), Ok(()));
    let other = leased_consent_authority(generation(1)?);
    assert!(matches!(
        bind_leased_consent_authority(&mut host, &other),
        Err(LeasedAuthorityBindingErrorV1::Host(_))
    ));
    other.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert!(host.read_fenced(|_| Ok(())).is_ok());
    Ok(())
}

#[test]
fn an_unshared_authority_is_refused_without_binding_anything() -> Check {
    let mut host = host()?;
    let unshared = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    assert_eq!(
        bind_leased_consent_authority(&mut host, &unshared),
        Err(LeasedAuthorityBindingErrorV1::NotLeased)
    );
    let leased = leased_consent_authority(generation(2)?);
    assert_eq!(bind_leased_consent_authority(&mut host, &leased), Ok(()));
    Ok(())
}

#[test]
fn a_quarantined_authority_is_refused_without_binding_anything() -> Check {
    let mut host = host()?;
    let quarantined = leased_consent_authority(generation(3)?);
    quarantined.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        bind_leased_consent_authority(&mut host, &quarantined),
        Err(LeasedAuthorityBindingErrorV1::Authority(
            ConsentAuthorityErrorV1::Quarantined
        ))
    );
    let leased = leased_consent_authority(generation(4)?);
    assert_eq!(bind_leased_consent_authority(&mut host, &leased), Ok(()));
    Ok(())
}

#[test]
fn every_refusal_has_a_fixed_text() {
    assert_eq!(
        LeasedAuthorityBindingErrorV1::NotLeased.to_string(),
        "profile composition binds only a leased consent authority"
    );
    assert_eq!(
        LeasedAuthorityBindingErrorV1::from(ConsentAuthorityErrorV1::Quarantined).to_string(),
        "consent authority quarantined"
    );
    assert_eq!(
        LeasedAuthorityBindingErrorV1::from(ErasureHostErrorV1::AdapterFailure).to_string(),
        ErasureHostErrorV1::AdapterFailure.to_string()
    );
}
