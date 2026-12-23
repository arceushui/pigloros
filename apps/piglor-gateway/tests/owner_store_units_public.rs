//! The shipped systemd units of the owner store deployment.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    const BOOTSTRAP: &str = include_str!(
        "../../../deploy/systemd/owner-store/piglor-gateway-owner-store-bootstrap.service"
    );
    const SERVE: &str = include_str!("../../../deploy/systemd/owner-store/piglor-gateway.service");
    const INSTALL: &str = include_str!(
        "../../../deploy/systemd/owner-store/piglor-gateway-owner-store-install.service"
    );
    const PRINCIPAL: &str = include_str!(
        "../../../deploy/systemd/owner-store/piglor-gateway-local-principal-provision.service"
    );
    const CONSENTS: &str = include_str!(
        "../../../deploy/systemd/owner-store/piglor-gateway-owner-store-principal-provision.service"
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
        for unit in [BOOTSTRAP, PRINCIPAL, INSTALL, CONSENTS, SERVE] {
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
        require(SERVE, &["Type=exec", "WantedBy=multi-user.target"]);
        require(
            SERVE,
            &["ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 127.0.0.1:8080 /var/lib/pigloros-owner-store/gateway.db --owner-store"],
        );
        assert_eq!(starting_with(SERVE, "LoadCredential"), [SIGNER_CREDENTIAL]);
    }

    #[test]
    fn the_bootstrap_unit_is_an_ordinary_serve_that_never_starts_at_boot() {
        require(
            BOOTSTRAP,
            &[
                "Type=exec",
                "After=network.target",
                "Conflicts=piglor-gateway.service",
                "Before=piglor-gateway.service",
                "ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 127.0.0.1:8080 /var/lib/pigloros-owner-store/gateway.db",
            ],
        );
        assert!(starting_with(BOOTSTRAP, "LoadCredential").is_empty());
        assert!(starting_with(BOOTSTRAP, "[Install]").is_empty());
    }

    #[test]
    fn each_step_is_ordered_after_the_ones_before_it() {
        require(
            PRINCIPAL,
            &["After=piglor-gateway-owner-store-bootstrap.service"],
        );
        require(
            INSTALL,
            &["After=piglor-gateway-owner-store-bootstrap.service piglor-gateway-local-principal-provision.service"],
        );
        require(
            CONSENTS,
            &["After=piglor-gateway-owner-store-bootstrap.service piglor-gateway-owner-store-install.service"],
        );
        require(
            SERVE,
            &["After=network.target piglor-gateway-owner-store-install.service"],
        );
    }

    #[test]
    fn the_consent_unit_provisions_the_installed_store_with_the_document_and_the_signer() {
        require(
            CONSENTS,
            &[
                "Type=oneshot",
                "Conflicts=piglor-gateway-owner-store-bootstrap.service piglor-gateway.service",
                "Before=piglor-gateway.service",
                "PrivateNetwork=yes",
                "ExecStart=/usr/bin/piglor-gateway provision-local-principal --owner-store /var/lib/pigloros-owner-store/gateway.db",
            ],
        );
        assert_eq!(
            starting_with(CONSENTS, "LoadCredential"),
            [PRINCIPAL_CREDENTIAL, SIGNER_CREDENTIAL]
        );
        assert!(starting_with(CONSENTS, "[Install]").is_empty());
    }

    #[test]
    fn each_one_shot_stops_both_serves_and_loads_only_its_credential() {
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
                    "Conflicts=piglor-gateway-owner-store-bootstrap.service piglor-gateway.service",
                    "Before=piglor-gateway.service",
                    "PrivateNetwork=yes",
                    &exec,
                ],
            );
            assert_eq!(starting_with(unit, "LoadCredential"), [credential]);
        }
    }
}
