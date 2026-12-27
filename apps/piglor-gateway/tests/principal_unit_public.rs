//! The shipped unit that records the Local Principal of an ordinary store.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    const UNIT: &str =
        include_str!("../../../deploy/systemd/piglor-gateway-local-principal-provision.service");

    fn starting_with(prefix: &str) -> Vec<&'static str> {
        UNIT.lines()
            .filter(|line| line.starts_with(prefix))
            .collect()
    }

    /// The document is loaded by its path, so it has to be there. The other
    /// credentials are loaded by name, so the unit also runs before they exist.
    #[test]
    fn the_unit_loads_the_document_and_the_credentials_that_come_later() {
        assert_eq!(
            starting_with("LoadCredential"),
            [
                "LoadCredentialEncrypted=pigloros.local-principal:/etc/credstore.encrypted/pigloros.local-principal.cred",
                "LoadCredentialEncrypted=pigloros.gateway-revocation-signer:pigloros.gateway-revocation-signer.cred",
                "LoadCredentialEncrypted=pigloros.resident-keys:pigloros.resident-keys.cred",
                "LoadCredentialEncrypted=pigloros.local-erasure-bundle:pigloros.local-erasure-bundle.cred",
                "LoadCredentialEncrypted=pigloros.local-erasure-bundle-signature:pigloros.local-erasure-bundle-signature.cred",
                "LoadCredentialEncrypted=pigloros.release-trust:pigloros.release-trust.cred",
            ]
        );
    }

    #[test]
    fn the_unit_stops_the_gateway_and_leaves_its_runtime_directory_alone() {
        assert_eq!(
            starting_with("Conflicts="),
            ["Conflicts=piglor-gateway.service"]
        );
        assert_eq!(starting_with("Before="), ["Before=piglor-gateway.service"]);
        assert_eq!(
            starting_with("ExecStart="),
            ["ExecStart=/usr/bin/piglor-gateway provision-local-principal /var/lib/pigloros/gateway.db"]
        );
        assert!(starting_with("RuntimeDirectory").is_empty());
    }
}
