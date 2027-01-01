//! The built program: what it prints, and how it ends, when it can't serve.
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::error::Error;
    use std::fs::{set_permissions, Permissions};
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    /// Runs the program, which has to fail with this line alone.
    fn fails_with(command: &mut Command, line: &str) -> Result<(), Box<dyn Error>> {
        let output = command.output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(String::from_utf8(output.stderr)?.trim_end(), line);
        Ok(())
    }

    #[test]
    fn a_wrong_command_prints_the_usage() -> Result<(), Box<dyn Error>> {
        fails_with(
            Command::new(env!("CARGO_BIN_EXE_piglor-inference")).arg("status"),
            "piglor-inference: usage: piglor-inference serve [--second-place <absolute directory>]",
        )
    }

    #[test]
    fn a_wrong_key_command_lists_the_commands() -> Result<(), Box<dyn Error>> {
        let output = Command::new(env!("CARGO_BIN_EXE_piglor-inference"))
            .args(["provenance-keys", "other"])
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let printed = String::from_utf8(output.stderr)?;
        assert!(
            printed.starts_with("Error: Usage: piglor-inference provenance-keys <command>."),
            "{printed}"
        );
        Ok(())
    }

    #[test]
    fn a_host_that_is_not_set_up_is_refused() -> Result<(), Box<dyn Error>> {
        let credentials = tempfile::tempdir()?;
        set_permissions(credentials.path(), Permissions::from_mode(0o755))?;
        let output = Command::new(env!("CARGO_BIN_EXE_piglor-inference"))
            .arg("serve")
            .env("CREDENTIALS_DIRECTORY", credentials.path())
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        let printed = String::from_utf8(output.stderr)?;
        // A host may have the Gateway's user or not.
        let reasons = [
            "this host has no user pigloros",
            "the credential pigloros.provenance-keys",
        ];
        assert!(
            reasons.iter().any(|reason| printed.contains(reason)),
            "{printed}"
        );
        Ok(())
    }
}
