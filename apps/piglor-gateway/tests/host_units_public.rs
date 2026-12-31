//! The shipped systemd units and drop-ins of a Local or Air-Gapped host.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::Path;

    const LOCAL: &str = include_str!("../../../deploy/systemd/piglor-gateway.service");
    const AIR_GAPPED: &str =
        include_str!("../../../deploy/systemd/air-gapped/piglor-gateway.service");
    const FORK: &str = include_str!("../../../deploy/systemd/drop-ins/local-fork-admission.conf");
    const ERASURE: &str = include_str!("../../../deploy/systemd/drop-ins/local-erasure.conf");
    const AIR_GAPPED_ERASURE: &str =
        include_str!("../../../deploy/systemd/drop-ins/air-gapped-local-erasure.conf");
    const ERASURE_PROVISION: &str =
        include_str!("../../../deploy/systemd/piglor-gateway-local-erasure-provision.service");
    const PRINCIPAL_PROVISION: &str =
        include_str!("../../../deploy/systemd/piglor-gateway-local-principal-provision.service");
    const EXPORT_SIGNER_PROVISION: &str =
        include_str!("../../../deploy/systemd/piglor-gateway-export-signer-provision.service");
    const RESIDENT_KEYS_SCRIPT: &str =
        include_str!("../../../deploy/systemd/piglor-gateway-resident-keys.sh");
    const JOURNAL: &str = include_str!("../../../deploy/systemd/journald@pigloros.conf");

    const LOCAL_SERVE: &str = "ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 127.0.0.1:8080 /var/lib/pigloros/gateway.db";
    const AIR_GAPPED_SERVE: &str = "ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-air-gapped-v1 127.0.0.1:8080 /var/lib/pigloros/gateway.db --bundle /usr/share/pigloros/closure";
    /// The second place that the erasure drop-ins and the principal unit name.
    const SECOND_PLACE: &str = "--resident-second-place /mnt/keys/gateway";
    const SERVE_UNIT: [&str; 15] = [
        "Type=exec",
        "User=pigloros",
        "Group=pigloros",
        "UMask=0007",
        "StateDirectory=pigloros",
        "StateDirectoryMode=0700",
        "RuntimeDirectory=pigloros",
        "RuntimeDirectoryMode=0750",
        "NoNewPrivileges=yes",
        "PrivateMounts=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "PrivateTmp=yes",
        "ProtectHome=yes",
        "ProtectSystem=strict",
        "WantedBy=multi-user.target",
    ];

    /// The path is relative, so a host without resident keys starts without
    /// the file. An absolute one would stop the unit.
    const RESIDENT_KEYS: &str =
        "LoadCredentialEncrypted=pigloros.resident-keys:pigloros.resident-keys.cred";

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

    fn credential(name: &str) -> String {
        format!("LoadCredentialEncrypted={name}:/etc/credstore.encrypted/{name}.cred")
    }

    fn require_credentials(unit: &str, names: &[&str]) {
        let expected = names
            .iter()
            .map(|name| credential(name))
            .collect::<Vec<_>>();
        assert_eq!(starting_with(unit, "LoadCredential"), expected);
    }

    #[test]
    fn each_serve_unit_starts_without_a_credential_or_a_socket() {
        for (unit, serve) in [(LOCAL, LOCAL_SERVE), (AIR_GAPPED, AIR_GAPPED_SERVE)] {
            require(unit, &SERVE_UNIT);
            assert_eq!(starting_with(unit, "ExecStart"), [serve]);
            assert_eq!(
                starting_with(unit, "ReadWritePaths"),
                [
                    "ReadWritePaths=/var/lib/pigloros",
                    "ReadWritePaths=/run/pigloros"
                ]
            );
            assert_eq!(starting_with(unit, "LoadCredential"), [RESIDENT_KEYS]);
            assert_eq!(
                starting_with(unit, "RuntimeDirectory"),
                ["RuntimeDirectory=pigloros", "RuntimeDirectoryMode=0750"]
            );
            assert_eq!(
                starting_with(unit, "LogNamespace"),
                ["LogNamespace=pigloros"]
            );
            assert!(starting_with(unit, "Sockets").is_empty());
        }
    }

    #[test]
    fn the_gateway_journal_keeps_a_line_about_a_week() {
        let settings = JOURNAL
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>();
        assert_eq!(
            settings,
            [
                "[Journal]",
                "MaxRetentionSec=7day",
                "MaxFileSec=1day",
                "SystemMaxUse=64M",
            ]
        );
    }

    #[test]
    fn the_air_gapped_unit_has_no_network_path() {
        require(
            AIR_GAPPED,
            &[
                "PrivateNetwork=yes",
                "CapabilityBoundingSet=",
                "AmbientCapabilities=",
                "After=nscd.service docker.service containerd.service crio.service k3s.service",
            ],
        );
        assert_eq!(
            starting_with(AIR_GAPPED, "InaccessiblePaths"),
            [
                "InaccessiblePaths=-/run/systemd/resolve -/run/avahi-daemon -/run/nscd -/run/dbus",
                "InaccessiblePaths=-/run/docker.sock -/run/docker -/run/cri-dockerd.sock -/run/containerd -/run/buildkit -/run/podman -/run/crio -/run/k3s",
                "InaccessiblePaths=-/run/lxd-installer.socket -/var/snap/lxd -/var/lib/lxd -/run/incus -/var/lib/incus -/run/snapd.socket -/run/snapd-snap.socket",
            ]
        );
        assert!(starting_with(LOCAL, "PrivateNetwork").is_empty());
    }

    /// Every file below `deploy/systemd` with its path from there.
    fn shipped() -> std::io::Result<Vec<(String, String)>> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/systemd");
        let mut directories = vec![root.clone()];
        let mut files = Vec::new();
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory)? {
                let path = entry?.path();
                if path.is_dir() {
                    directories.push(path);
                    continue;
                }
                let name = path.strip_prefix(&root).unwrap_or(&path);
                files.push((
                    name.to_string_lossy().into_owned(),
                    std::fs::read_to_string(&path)?,
                ));
            }
        }
        files.sort();
        Ok(files)
    }

    /// The settings of the `[Service]` section, as systemd reads them.
    fn service_settings(unit: &str) -> Vec<&str> {
        unit.lines()
            .map(str::trim)
            .skip_while(|line| *line != "[Service]")
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .collect()
    }

    /// The sockets of daemons that would look up a name or connect for a
    /// process are files, so a private network alone doesn't close them.
    #[test]
    fn every_unit_of_the_program_hides_the_same_host_daemons() -> std::io::Result<()> {
        let hidden = starting_with(AIR_GAPPED, "InaccessiblePaths");
        assert_eq!(hidden.len(), 3);
        for path in &hidden {
            assert!(
                RESIDENT_KEYS_SCRIPT.contains(&format!("\"{path}\"")),
                "{path}"
            );
        }
        let mut units = 0;
        for (name, text) in shipped()? {
            let settings = service_settings(&text);
            assert!(!settings.contains(&"InaccessiblePaths="), "{name}");
            let runs_the_program = settings
                .iter()
                .any(|line| line.starts_with("ExecStart=/usr/bin/piglor-gateway "));
            if runs_the_program && !text.contains("\nExecStart=\n") {
                let found = settings
                    .into_iter()
                    .filter(|line| line.starts_with("InaccessiblePaths"))
                    .collect::<Vec<_>>();
                assert_eq!(found, hidden, "{name}");
                units += 1;
            }
        }
        assert_eq!(units, 14);
        Ok(())
    }

    /// No other shipped file, a drop-in included, may touch the address rule.
    #[test]
    fn each_local_serve_unit_reaches_no_other_computer() -> std::io::Result<()> {
        let mut guarded = Vec::new();
        for (name, text) in shipped()? {
            let settings = service_settings(&text);
            let rules = text.lines().filter(|line| line.contains("IPAddress"));
            let is_local_serve = Path::new(&name)
                .extension()
                .is_some_and(|extension| extension == "service")
                && settings.iter().any(|line| {
                    line.starts_with("ExecStart=/usr/bin/piglor-gateway serve ")
                        && line
                            .split_whitespace()
                            .any(|word| word == "gateway-mode-local-v1")
                });
            if !is_local_serve {
                assert_eq!(rules.count(), 0, "{name}");
                continue;
            }
            assert_eq!(rules.count(), 2, "{name}");
            for rule in ["IPAddressDeny=any", "IPAddressAllow=127.0.0.1 ::1"] {
                assert!(settings.contains(&rule), "{name}: {rule}");
            }
            let daemons = starting_with(AIR_GAPPED, "After=");
            require(&text, &daemons);
            guarded.push(name);
        }
        assert_eq!(
            guarded,
            [
                "owner-store/piglor-gateway-owner-store-bootstrap.service",
                "owner-store/piglor-gateway.service",
                "piglor-gateway.service",
            ]
        );
        Ok(())
    }

    #[test]
    fn the_fork_drop_in_adds_the_socket_and_its_three_credentials() {
        require_credentials(
            FORK,
            &[
                "pigloros.fork-admission-auth",
                "pigloros.fork-admission-host-signer",
                "pigloros.fork-classifier-profile",
            ],
        );
        let serve = format!("{LOCAL_SERVE} --require-local-fork-authority");
        assert_eq!(
            starting_with(FORK, "ExecStart"),
            ["ExecStart=", serve.as_str()]
        );
        require(FORK, &["[Service]"]);
        // The serve unit has the socket's directory already.
        assert!(starting_with(FORK, "RuntimeDirectory").is_empty());
        assert!(starting_with(FORK, "ReadWritePaths").is_empty());
    }

    #[test]
    fn each_erasure_drop_in_keeps_its_profile_and_requires_the_export_signer() {
        let flags = "--require-local-erasure --require-export-signer";
        let local = format!("{LOCAL_SERVE} {flags} {SECOND_PLACE}");
        let air_gapped = AIR_GAPPED_SERVE.replace(" --bundle", &format!(" {flags} --bundle"));
        let air_gapped = format!("{air_gapped} {SECOND_PLACE}");
        for (drop_in, serve) in [(ERASURE, local), (AIR_GAPPED_ERASURE, air_gapped)] {
            require(drop_in, &["[Service]"]);
            require_credentials(
                drop_in,
                &[
                    "pigloros.local-erasure-bundle",
                    "pigloros.local-erasure-bundle-signature",
                    "pigloros.local-erasure-signer",
                    "pigloros.release-trust",
                    "pigloros.gateway-export-signer",
                ],
            );
            assert_eq!(
                starting_with(drop_in, "ExecStart"),
                ["ExecStart=", serve.as_str()]
            );
            // The `-` lets the unit start on a host without the directory.
            assert_eq!(
                starting_with(drop_in, "ReadWritePaths"),
                ["ReadWritePaths=-/mnt/keys/gateway"]
            );
        }
    }

    #[test]
    fn the_export_signer_unit_registers_its_credential_while_the_gateway_is_stopped() {
        require(
            EXPORT_SIGNER_PROVISION,
            &[
                "Conflicts=piglor-gateway.service",
                "Before=piglor-gateway.service",
                "Type=oneshot",
                "User=pigloros",
                "PrivateNetwork=yes",
                "ReadWritePaths=/var/lib/pigloros",
            ],
        );
        require_credentials(EXPORT_SIGNER_PROVISION, &["pigloros.gateway-export-signer"]);
        assert_eq!(
            starting_with(EXPORT_SIGNER_PROVISION, "ExecStart"),
            ["ExecStart=/usr/bin/piglor-gateway provision-export-signer /var/lib/pigloros/gateway.db"]
        );
    }

    #[test]
    fn the_erasure_provisioning_root_is_local_unless_a_drop_in_names_another() {
        assert_eq!(
            starting_with(ERASURE_PROVISION, "Environment"),
            ["Environment=PIGLOR_ERASURE_ROOT=erasure-bundle/local"]
        );
        assert_eq!(
            starting_with(ERASURE_PROVISION, "ExecStart"),
            ["ExecStart=/usr/bin/piglor-gateway provision-local-erasure /var/lib/pigloros/gateway.db --issued-by ${PIGLOR_ERASURE_ROOT} --signer-owner pigloros.local-erasure-signer --out /var/lib/pigloros/local-erasure-bundle.elb1"]
        );
    }

    /// The document is loaded by its path, so it has to be there. The other
    /// credentials are loaded by name, so the unit also runs before they exist.
    #[test]
    fn the_principal_unit_loads_the_document_and_the_credentials_that_come_later() {
        let document = credential("pigloros.local-principal");
        let later = [
            "pigloros.gateway-revocation-signer",
            "pigloros.resident-keys",
            "pigloros.local-erasure-bundle",
            "pigloros.local-erasure-bundle-signature",
            "pigloros.release-trust",
        ]
        .map(|name| format!("LoadCredentialEncrypted={name}:{name}.cred"));
        let mut expected = vec![document.as_str()];
        expected.extend(later.iter().map(String::as_str));
        assert_eq!(
            starting_with(PRINCIPAL_PROVISION, "LoadCredential"),
            expected
        );
    }

    #[test]
    fn the_principal_unit_stops_the_gateway_and_leaves_its_runtime_directory_alone() {
        assert_eq!(
            starting_with(PRINCIPAL_PROVISION, "Conflicts="),
            ["Conflicts=piglor-gateway.service"]
        );
        assert_eq!(
            starting_with(PRINCIPAL_PROVISION, "Before="),
            ["Before=piglor-gateway.service"]
        );
        let provision = format!(
            "ExecStart=/usr/bin/piglor-gateway provision-local-principal /var/lib/pigloros/gateway.db {SECOND_PLACE}"
        );
        assert_eq!(
            starting_with(PRINCIPAL_PROVISION, "ExecStart="),
            [provision.as_str()]
        );
        assert!(starting_with(PRINCIPAL_PROVISION, "RuntimeDirectory").is_empty());
    }
}
