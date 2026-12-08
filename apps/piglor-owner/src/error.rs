//! The closed set of owner command failures and their fixed `error:` lines.

use std::fmt;

use pos_owner_adapter::root::OwnerRootErrorV1;

/// Why a command did not complete, as the one fixed line it reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CliError {
    /// No command was named.
    MissingCommand,
    /// The command name is not one of the commands.
    UnknownCommand,
    /// A required argument is missing.
    MissingArgument,
    /// More arguments were given than the command takes.
    UnexpectedArgument,
    /// The subject id is not a ULID.
    InvalidSubject,
    /// The store path is empty or has no file name.
    InvalidStorePath,
    /// The field tag is empty, too long or not UTF-8.
    InvalidFieldTag,
    /// Standard input is a terminal.
    StdinIsTerminal,
    /// Standard output is a terminal.
    StdoutIsTerminal,
    /// The input is longer than the command accepts.
    InputTooLarge,
    /// Standard input could not be read.
    InputUnreadable,
    /// Standard output could not be written.
    OutputFailed,
    /// The state directory could not be resolved.
    StateDirectoryUnavailable,
    /// The store is not installed, is locked or is not the qualified store.
    StoreUnavailable,
    /// The owner interface is unavailable.
    InterfaceUnavailable,
    /// The registry refused the owner signing identity.
    SigningIdentityRefused,
    /// No authenticator could be opened.
    AuthenticatorUnavailable,
    /// The ceremony did not complete.
    CeremonyFailed,
    /// The registry or the key store refused the operation.
    RegistryRefused,
    /// The subject has no single root Timeline to act on.
    SubjectUnavailable,
    /// The input document is not valid.
    InvalidDocument,
    /// The write was refused.
    WriteRefused,
    /// The field could not be read.
    ReadRefused,
    /// The process could not be hardened.
    HardeningFailed,
    /// The command is not built into this executable yet.
    NotImplemented,
}

impl CliError {
    /// Every kind, in declaration order.
    pub const ALL: [Self; 25] = [
        Self::MissingCommand,
        Self::UnknownCommand,
        Self::MissingArgument,
        Self::UnexpectedArgument,
        Self::InvalidSubject,
        Self::InvalidStorePath,
        Self::InvalidFieldTag,
        Self::StdinIsTerminal,
        Self::StdoutIsTerminal,
        Self::InputTooLarge,
        Self::InputUnreadable,
        Self::OutputFailed,
        Self::StateDirectoryUnavailable,
        Self::StoreUnavailable,
        Self::InterfaceUnavailable,
        Self::SigningIdentityRefused,
        Self::AuthenticatorUnavailable,
        Self::CeremonyFailed,
        Self::RegistryRefused,
        Self::SubjectUnavailable,
        Self::InvalidDocument,
        Self::WriteRefused,
        Self::ReadRefused,
        Self::HardeningFailed,
        Self::NotImplemented,
    ];

    /// The fixed text after `error: `.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::MissingCommand => "missing command",
            Self::UnknownCommand => "unknown command",
            Self::MissingArgument => "missing argument",
            Self::UnexpectedArgument => "unexpected argument",
            Self::InvalidSubject => "invalid subject id",
            Self::InvalidStorePath => "invalid store path",
            Self::InvalidFieldTag => "invalid field tag",
            Self::StdinIsTerminal => "standard input is a terminal",
            Self::StdoutIsTerminal => "standard output is a terminal",
            Self::InputTooLarge => "input too large",
            Self::InputUnreadable => "cannot read standard input",
            Self::OutputFailed => "cannot write standard output",
            Self::StateDirectoryUnavailable => "state directory unavailable",
            Self::StoreUnavailable => "store unavailable",
            Self::InterfaceUnavailable => "owner interface unavailable",
            Self::SigningIdentityRefused => "owner signing identity refused",
            Self::AuthenticatorUnavailable => "authenticator unavailable",
            Self::CeremonyFailed => "ceremony failed",
            Self::RegistryRefused => "registry refused",
            Self::SubjectUnavailable => "subject unavailable",
            Self::InvalidDocument => "invalid input document",
            Self::WriteRefused => "write refused",
            Self::ReadRefused => "read refused",
            Self::HardeningFailed => "process hardening failed",
            Self::NotImplemented => "not implemented in this build",
        }
    }

    /// Whether the invocation, not the operation, was wrong.
    #[must_use]
    pub const fn is_usage(self) -> bool {
        matches!(
            self,
            Self::MissingCommand
                | Self::UnknownCommand
                | Self::MissingArgument
                | Self::UnexpectedArgument
                | Self::InvalidSubject
                | Self::InvalidStorePath
                | Self::InvalidFieldTag
        )
    }

    /// The process exit status: 2 for a usage error, 1 for every other failure.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        if self.is_usage() {
            2
        } else {
            1
        }
    }

    /// The exact bytes written to standard error.
    #[must_use]
    pub fn line(self) -> String {
        format!("error: {}\n", self.text())
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for CliError {}

impl From<OwnerRootErrorV1> for CliError {
    fn from(error: OwnerRootErrorV1) -> Self {
        match error {
            OwnerRootErrorV1::StoreLockUnavailable => Self::StoreUnavailable,
            OwnerRootErrorV1::InterfaceUnavailable => Self::InterfaceUnavailable,
            OwnerRootErrorV1::SigningIdentityRefused => Self::SigningIdentityRefused,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_a_distinct_one_line_text_and_the_documented_exit_code() {
        let mut texts: Vec<&str> = CliError::ALL.iter().map(|kind| kind.text()).collect();
        texts.sort_unstable();
        texts.dedup();
        assert_eq!(texts.len(), CliError::ALL.len());
        for kind in CliError::ALL {
            assert_eq!(kind.line(), format!("error: {kind}\n"));
            assert!(!kind.text().contains('\n'));
            assert_eq!(kind.exit_code(), if kind.is_usage() { 2 } else { 1 });
        }
        assert_eq!(CliError::UnknownCommand.exit_code(), 2);
        assert_eq!(CliError::StoreUnavailable.exit_code(), 1);
    }

    #[test]
    fn root_refusals_map_to_their_kinds() {
        assert_eq!(
            CliError::from(OwnerRootErrorV1::StoreLockUnavailable),
            CliError::StoreUnavailable
        );
        assert_eq!(
            CliError::from(OwnerRootErrorV1::InterfaceUnavailable),
            CliError::InterfaceUnavailable
        );
        assert_eq!(
            CliError::from(OwnerRootErrorV1::SigningIdentityRefused),
            CliError::SigningIdentityRefused
        );
    }
}
