//! The shipped systemd unit of the service.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    const UNIT: &str = include_str!("../../../deploy/systemd/piglor-inference.service");
    const GATEWAY: &str = include_str!("../../../deploy/systemd/air-gapped/piglor-gateway.service");
    const LOCAL_GATEWAY: &str = include_str!("../../../deploy/systemd/piglor-gateway.service");
    const OWNER_GATEWAY: &str =
        include_str!("../../../deploy/systemd/owner-store/piglor-gateway.service");
    const DROP_IN: &str = include_str!("../../../deploy/systemd/drop-ins/inference-keys.conf");
    const SCRIPT: &str = include_str!("../../../deploy/systemd/piglor-provenance-keys.sh");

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

    /// A unit that names a group that isn't there doesn't start, so only the
    /// drop-in names it.
    #[test]
    fn only_the_drop_in_gives_the_gateway_the_services_group() {
        let settings: Vec<&str> = DROP_IN
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            settings,
            ["[Service]", "SupplementaryGroups=pigloros-inference"]
        );
        for gateway in [GATEWAY, LOCAL_GATEWAY, OWNER_GATEWAY] {
            assert!(!gateway.contains("pigloros-inference"));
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

    /// The operator's commands, and with them a restore, open the key file
    /// under units that are as closed as the service's.
    #[test]
    fn the_units_of_the_commands_are_as_closed_as_the_service() {
        let settings: Vec<&str> = SCRIPT
            .lines()
            .map(|line| line.trim().trim_matches('"'))
            .collect();
        for setting in [
            "LimitCORE=",
            "NoNewPrivileges=",
            "Private",
            "InaccessiblePaths=",
            "Protect",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "SystemCall",
            "Restrict",
            "LockPersonality=",
            "MemoryDenyWriteExecute=",
        ] {
            let lines = starting_with(UNIT, setting);
            assert!(!lines.is_empty(), "{setting}");
            for line in lines {
                assert!(settings.contains(&line), "{line}");
            }
        }
    }
}
