//! The shipped systemd unit of the service.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    const UNIT: &str = include_str!("../../../deploy/systemd/piglor-inference.service");
    const GATEWAY: &str = include_str!("../../../deploy/systemd/air-gapped/piglor-gateway.service");

    fn starting_with<'a>(unit: &'a str, prefix: &str) -> Vec<&'a str> {
        unit.lines()
            .filter(|line| line.starts_with(prefix))
            .collect()
    }

    #[test]
    fn the_service_has_its_own_user_directories_and_credential() {
        for (setting, lines) in [
            ("User=", &["User=pigloros-inference"][..]),
            ("Group=", &["Group=pigloros-inference"][..]),
            (
                "StateDirectory",
                &[
                    "StateDirectory=pigloros-inference",
                    "StateDirectoryMode=0700",
                ][..],
            ),
            (
                "RuntimeDirectory",
                &[
                    "RuntimeDirectory=pigloros-inference",
                    "RuntimeDirectoryMode=0750",
                ][..],
            ),
            (
                "LoadCredential",
                &["LoadCredentialEncrypted=pigloros.provenance-keys:pigloros.provenance-keys.cred"]
                    [..],
            ),
            ("ExecStart", &["ExecStart=/usr/bin/piglor-inference serve"][..]),
        ] {
            assert_eq!(starting_with(UNIT, setting), lines);
        }
    }

    #[test]
    fn the_service_leaves_no_core_file_and_reaches_no_network() {
        for (setting, line) in [
            ("LimitCORE", "LimitCORE=0"),
            ("PrivateNetwork", "PrivateNetwork=yes"),
            ("RestrictAddressFamilies", "RestrictAddressFamilies=AF_UNIX"),
            ("NoNewPrivileges", "NoNewPrivileges=yes"),
            ("CapabilityBoundingSet", "CapabilityBoundingSet="),
            ("ProtectSystem", "ProtectSystem=strict"),
        ] {
            assert_eq!(starting_with(UNIT, setting), [line]);
        }
        let hidden = starting_with(GATEWAY, "InaccessiblePaths");
        assert_eq!(starting_with(UNIT, "InaccessiblePaths"), hidden);
        // A path that does not exist yet is not hidden.
        let daemons =
            "After=nscd.service docker.service containerd.service crio.service k3s.service";
        assert_eq!(starting_with(UNIT, "After"), [daemons]);
        // A user namespace would hide the peer's user from the service.
        assert!(starting_with(UNIT, "PrivateUsers").is_empty());
    }
}
