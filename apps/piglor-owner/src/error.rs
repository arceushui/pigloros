//! The closed set of owner command failures and their fixed `error:` lines.

use std::fmt;

use pos_core::StoreVersionRefusalV1;
use pos_owner_adapter::root::OwnerRootErrorV1;
use pos_owner_bridge::BridgeError;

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
    /// The erasure fence table of the store cannot be read.
    ErasureFenceUnreadable,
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
    /// The subject's single root or the consent Timeline does not exist.
    SubjectUnavailable,
    /// The input document is not valid.
    InvalidDocument,
    /// The write was refused.
    WriteRefused,
    /// The field could not be read.
    ReadRefused,
    /// The process could not be hardened.
    HardeningFailed,
    /// The subject has no active data key to rotate.
    NotEnrolled,
    /// Only keys whose destruction is pending remain, so the command waits.
    DestructionRetryLater,
    /// The typed confirmation is not the subject ID.
    ConfirmationMismatch,
    /// The subject already has an active or retained data key.
    AlreadyEnrolled,
    /// A data key of the subject ended in a definite destruction failure.
    DestructionFailed,
    /// A data key of the subject is pending destruction under another
    /// authorization.
    DestructionConflict,
    /// The database is newer than this program.
    StoreNewer,
    /// The database was not made by this version of the program.
    StoreNotThisVersion,
}

impl CliError {
    /// Every kind, in declaration order.
    pub const ALL: [Self; 33] = [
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
        Self::ErasureFenceUnreadable,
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
        Self::NotEnrolled,
        Self::DestructionRetryLater,
        Self::ConfirmationMismatch,
        Self::AlreadyEnrolled,
        Self::DestructionFailed,
        Self::DestructionConflict,
        Self::StoreNewer,
        Self::StoreNotThisVersion,
    ];

    /// The fixed text of each kind, in declaration order.
    const TEXTS: [&str; 33] = [
        "missing command",
        "unknown command",
        "missing argument",
        "unexpected argument",
        "invalid subject id",
        "invalid store path",
        "invalid field tag",
        "standard input is a terminal",
        "standard output is a terminal",
        "input too large",
        "cannot read standard input",
        "cannot write standard output",
        "state directory unavailable",
        "store unavailable",
        "erasure fence unreadable",
        "owner interface unavailable",
        "owner signing identity refused",
        "authenticator unavailable",
        "ceremony failed",
        "registry refused",
        "subject unavailable",
        "invalid input document",
        "write refused",
        "read refused",
        "process hardening failed",
        "not enrolled",
        "destruction pending, retry later",
        "confirmation mismatch",
        "already enrolled",
        "destruction failed",
        "destruction pending under another authorization",
        "the database is newer than this program",
        "the database was not made by this version of the program",
    ];

    /// The fixed text after `error: `.
    #[must_use]
    pub const fn text(self) -> &'static str {
        Self::TEXTS[self as usize]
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

const fn root_refusal(error: OwnerRootErrorV1) -> CliError {
    match error {
        OwnerRootErrorV1::StoreLockUnavailable => CliError::StoreUnavailable,
        OwnerRootErrorV1::ErasureFenceUnreadable => CliError::ErasureFenceUnreadable,
        OwnerRootErrorV1::InterfaceUnavailable => CliError::InterfaceUnavailable,
        refused
        @ (OwnerRootErrorV1::SigningIdentityRefused | OwnerRootErrorV1::StoreVersion(_)) => {
            version_or_identity_refusal(refused)
        }
    }
}

/// The kind of a refused store version, and else of a refused signing identity.
const fn version_or_identity_refusal(error: OwnerRootErrorV1) -> CliError {
    match error {
        OwnerRootErrorV1::StoreVersion(StoreVersionRefusalV1::Newer { .. }) => CliError::StoreNewer,
        OwnerRootErrorV1::StoreVersion(StoreVersionRefusalV1::NotThisVersion { .. }) => {
            CliError::StoreNotThisVersion
        }
        OwnerRootErrorV1::SigningIdentityRefused
        | OwnerRootErrorV1::StoreLockUnavailable
        | OwnerRootErrorV1::ErasureFenceUnreadable
        | OwnerRootErrorV1::InterfaceUnavailable => CliError::SigningIdentityRefused,
    }
}

impl From<OwnerRootErrorV1> for CliError {
    fn from(error: OwnerRootErrorV1) -> Self {
        root_refusal(error)
    }
}

impl From<BridgeError> for CliError {
    fn from(error: BridgeError) -> Self {
        match error {
            BridgeError::Owner(_) => Self::RegistryRefused,
            _ => Self::CeremonyFailed,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_owner_bridge::{OwnerError, OwnerErrorKind, UnavailableCode};

    use super::*;

    /// The position in `ALL` and the exit status of each kind. The match has
    /// no wildcard, so a new kind must be classified here to compile.
    const fn expected(kind: CliError) -> (usize, u8) {
        match kind {
            CliError::MissingCommand => (0, 2),
            CliError::UnknownCommand => (1, 2),
            CliError::MissingArgument => (2, 2),
            CliError::UnexpectedArgument => (3, 2),
            CliError::InvalidSubject => (4, 2),
            CliError::InvalidStorePath => (5, 2),
            CliError::InvalidFieldTag => (6, 2),
            CliError::StdinIsTerminal => (7, 1),
            CliError::StdoutIsTerminal => (8, 1),
            CliError::InputTooLarge => (9, 1),
            CliError::InputUnreadable => (10, 1),
            CliError::OutputFailed => (11, 1),
            CliError::StateDirectoryUnavailable => (12, 1),
            CliError::StoreUnavailable => (13, 1),
            CliError::ErasureFenceUnreadable => (14, 1),
            CliError::InterfaceUnavailable => (15, 1),
            CliError::SigningIdentityRefused => (16, 1),
            CliError::AuthenticatorUnavailable => (17, 1),
            CliError::CeremonyFailed => (18, 1),
            CliError::RegistryRefused => (19, 1),
            CliError::SubjectUnavailable => (20, 1),
            CliError::InvalidDocument => (21, 1),
            CliError::WriteRefused => (22, 1),
            CliError::ReadRefused => (23, 1),
            CliError::HardeningFailed => (24, 1),
            CliError::NotEnrolled => (25, 1),
            CliError::DestructionRetryLater => (26, 1),
            CliError::ConfirmationMismatch => (27, 1),
            CliError::AlreadyEnrolled => (28, 1),
            CliError::DestructionFailed => (29, 1),
            CliError::DestructionConflict => (30, 1),
            CliError::StoreNewer => (31, 1),
            CliError::StoreNotThisVersion => (32, 1),
        }
    }

    #[test]
    fn each_owner_root_refusal_maps_to_its_kind() {
        let cases = [
            (
                OwnerRootErrorV1::StoreLockUnavailable,
                CliError::StoreUnavailable,
            ),
            (
                OwnerRootErrorV1::ErasureFenceUnreadable,
                CliError::ErasureFenceUnreadable,
            ),
            (
                OwnerRootErrorV1::InterfaceUnavailable,
                CliError::InterfaceUnavailable,
            ),
            (
                OwnerRootErrorV1::SigningIdentityRefused,
                CliError::SigningIdentityRefused,
            ),
            (
                OwnerRootErrorV1::StoreVersion(StoreVersionRefusalV1::Newer { found: 2 }),
                CliError::StoreNewer,
            ),
            (
                OwnerRootErrorV1::StoreVersion(StoreVersionRefusalV1::NotThisVersion { found: 0 }),
                CliError::StoreNotThisVersion,
            ),
        ];
        for (error, kind) in cases {
            assert_eq!(CliError::from(error), kind);
        }
    }

    #[test]
    fn each_kind_reports_its_fixed_text() {
        let expected_texts = [
            "missing command",
            "unknown command",
            "missing argument",
            "unexpected argument",
            "invalid subject id",
            "invalid store path",
            "invalid field tag",
            "standard input is a terminal",
            "standard output is a terminal",
            "input too large",
            "cannot read standard input",
            "cannot write standard output",
            "state directory unavailable",
            "store unavailable",
            "erasure fence unreadable",
            "owner interface unavailable",
            "owner signing identity refused",
            "authenticator unavailable",
            "ceremony failed",
            "registry refused",
            "subject unavailable",
            "invalid input document",
            "write refused",
            "read refused",
            "process hardening failed",
            "not enrolled",
            "destruction pending, retry later",
            "confirmation mismatch",
            "already enrolled",
            "destruction failed",
            "destruction pending under another authorization",
            "the database is newer than this program",
            "the database was not made by this version of the program",
        ];
        for (kind, text) in CliError::ALL.iter().zip(expected_texts) {
            assert_eq!(kind.text(), text);
        }
    }

    #[test]
    fn all_lists_every_kind_once_in_order() {
        assert_eq!(CliError::ALL.len(), 33);
        for (position, kind) in CliError::ALL.iter().enumerate() {
            assert_eq!(expected(*kind).0, position);
            assert_eq!(*kind as usize, position);
        }
    }

    #[test]
    fn usage_kinds_exit_two_and_every_other_kind_exits_one() {
        for kind in CliError::ALL {
            let (_, status) = expected(kind);
            assert_eq!(kind.exit_code(), status);
            assert_eq!(kind.is_usage(), status == 2);
        }
    }

    #[test]
    fn every_kind_has_a_distinct_one_line_text() {
        let mut texts: Vec<&str> = CliError::ALL.iter().map(|kind| kind.text()).collect();
        texts.sort_unstable();
        texts.dedup();
        assert_eq!(texts.len(), CliError::ALL.len());
        for kind in CliError::ALL {
            assert!(!kind.text().is_empty());
            assert!(!kind.text().contains('\n'));
            assert_eq!(kind.line(), format!("error: {}\n", kind.text()));
            assert_eq!(kind.to_string(), kind.text());
        }
    }

    #[test]
    fn root_refusals_map_to_their_kinds() {
        assert_eq!(
            CliError::from(OwnerRootErrorV1::StoreLockUnavailable),
            CliError::StoreUnavailable
        );
        assert_eq!(
            CliError::from(OwnerRootErrorV1::ErasureFenceUnreadable),
            CliError::ErasureFenceUnreadable
        );
        assert_eq!(CliError::ErasureFenceUnreadable.exit_code(), 1);
        assert_eq!(
            CliError::ErasureFenceUnreadable.line(),
            "error: erasure fence unreadable\n"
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

    #[test]
    fn owner_port_refusals_are_registry_refusals_and_every_other_failure_a_ceremony_failure() {
        assert_eq!(
            CliError::from(BridgeError::Owner(OwnerError::new(OwnerErrorKind::Wrap))),
            CliError::RegistryRefused
        );
        assert_eq!(
            CliError::from(BridgeError::Owner(OwnerError::new(
                OwnerErrorKind::Registry
            ))),
            CliError::RegistryRefused
        );
        assert_eq!(
            CliError::from(BridgeError::Unavailable(
                UnavailableCode::InterfaceUnavailable
            )),
            CliError::CeremonyFailed
        );
    }
}
