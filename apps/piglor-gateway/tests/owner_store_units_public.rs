//! The shipped systemd units of the owner store deployment.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    const SERVE: &str = include_str!("../../../deploy/systemd/owner-store/piglor-gateway.service");
    const INSTALL: &str = include_str!(
        "../../../deploy/systemd/owner-store/piglor-gateway-owner-store-install.service"
    );
    const PRINCIPAL: &str = include_str!(
        "../../../deploy/systemd/owner-store/piglor-gateway-local-principal-provision.service"
    );
    const SIGNER_CREDENTIAL: &str = "LoadCredentialEncrypted=pigloros.gateway-revocation-signer:/etc/credstore.encrypted/pigloros.gateway-revocation-signer.cred";
    const PRINCIPAL_CREDENTIAL: &str = "LoadCredentialEncrypted=pigloros.local-principal:/etc/credstore.encrypted/pigloros.local-principal.cred";

    fn require(unit: &str, required: &[&str]) {
        let lines = unit.lines().collect::<Vec<_>>();
        for line in required {
            assert!(lines.contains(line), "{line}");
        }
    }

    fn starting_with<'a>(unit: &'a str, prefix: &str) -> Vec<&'a str> {
        unit.lines()
            .filter(|line| line.starts_with(prefix))
            .collect()
    }

    #[test]
    fn every_unit_runs_as_the_operator_over_the_private_owner_store_directory() {
        for unit in [SERVE, INSTALL, PRINCIPAL] {
            require(
                unit,
                &[
                    "User=<operator>",
                    "Group=<operator group>",
                    "UMask=0077",
                    "StateDirectory=pigloros-owner-store",
                    "StateDirectoryMode=0700",
                    "ProtectHome=yes",
                    "ProtectSystem=strict",
                    "ReadWritePaths=/var/lib/pigloros-owner-store",
                ],
            );
            assert!(starting_with(unit, "RuntimeDirectory").is_empty());
        }
    }

    #[test]
    fn the_serve_unit_serves_the_owner_store_with_only_the_signer() {
        require(
            SERVE,
            &["ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 127.0.0.1:8080 /var/lib/pigloros-owner-store/gateway.db --owner-store"],
        );
        assert_eq!(starting_with(SERVE, "LoadCredential"), [SIGNER_CREDENTIAL]);
    }

    #[test]
    fn each_one_shot_stops_the_gateway_and_loads_only_its_credential() {
        for (unit, command, credential) in [
            (INSTALL, "install-owner-store", SIGNER_CREDENTIAL),
            (PRINCIPAL, "provision-local-principal", PRINCIPAL_CREDENTIAL),
        ] {
            let exec = format!(
                "ExecStart=/usr/bin/piglor-gateway {command} /var/lib/pigloros-owner-store/gateway.db"
            );
            require(
                unit,
                &[
                    "Type=oneshot",
                    "Conflicts=piglor-gateway.service",
                    "Before=piglor-gateway.service",
                    "PrivateNetwork=yes",
                    &exec,
                ],
            );
            assert_eq!(starting_with(unit, "LoadCredential"), [credential]);
        }
    }
}
