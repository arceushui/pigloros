//! Command-line parsing: `piglor-owner <command> <subject-id> <sqlite-path> [<field-tag>]`.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use pos_core::EntityId;
use pos_crypto::subject_ciphertext::MAX_SUBJECT_FIELD_TAG_BYTES;
use pos_owner_bridge_codec::SubjectId;
use ulid::Ulid;

use crate::error::CliError;

/// The text `--help` prints.
pub const HELP: &str = concat!(
    "usage: piglor-owner <command> <subject-id> <sqlite-path> [<field-tag>]\n",
    "\n",
    "commands:\n",
    "  enroll         <subject-id> <sqlite-path>\n",
    "  write-field    <subject-id> <sqlite-path> <field-tag>  plaintext on standard input\n",
    "  read-field     <subject-id> <sqlite-path> <field-tag>  plaintext on standard output\n",
    "  grant-consent  <subject-id> <sqlite-path>              policy document on standard input\n",
    "  rotate         <subject-id> <sqlite-path>              subject ID typed on the terminal\n",
    "  destroy        <subject-id> <sqlite-path>              subject ID typed on the terminal\n",
);

/// One owner command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Enroll the subject's key.
    Enroll,
    /// Write one field of the subject from standard input.
    WriteField,
    /// Read one field of the subject to standard output.
    ReadField,
    /// Grant the consent policy document on standard input.
    GrantConsent,
    /// Rotate the subject's data key to a new epoch.
    Rotate,
    /// Destroy every data key of the subject.
    Destroy,
}

impl Command {
    const NAMES: [(&'static str, Self); 6] = [
        ("enroll", Self::Enroll),
        ("write-field", Self::WriteField),
        ("read-field", Self::ReadField),
        ("grant-consent", Self::GrantConsent),
        ("rotate", Self::Rotate),
        ("destroy", Self::Destroy),
    ];

    fn from_name(name: &OsStr) -> Option<Self> {
        let name = name.to_str()?;
        Self::NAMES
            .iter()
            .find_map(|(known, command)| (*known == name).then_some(*command))
    }

    const fn takes_tag(self) -> bool {
        matches!(self, Self::WriteField | Self::ReadField)
    }
}

/// One parsed invocation of a command.
#[derive(Clone, Eq, PartialEq)]
pub struct Request {
    /// The command to run.
    pub command: Command,
    /// The subject it acts for.
    pub subject: EntityId,
    /// The path of the installed store's main file.
    pub store: PathBuf,
    /// The field tag, for the commands that take one.
    pub tag: Option<String>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("command", &self.command)
            .finish_non_exhaustive()
    }
}

impl Request {
    /// The subject as the bridge names it.
    #[must_use]
    pub const fn subject_id(&self) -> SubjectId {
        SubjectId::from_bytes(self.subject.inner().to_bytes())
    }
}

/// What the arguments ask for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Invocation {
    /// Print the help text.
    Help,
    /// Run a command.
    Run(Request),
}

/// Parse the arguments after the program name.
///
/// # Errors
/// Returns the usage error of the first argument that is missing, unknown,
/// unexpected or invalid.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Invocation, CliError> {
    let mut args = args.into_iter();
    let first = args.next().ok_or(CliError::MissingCommand)?;
    if first.to_str() == Some("--help") {
        return args
            .next()
            .map_or(Ok(Invocation::Help), |_| Err(CliError::UnexpectedArgument));
    }
    let command = Command::from_name(&first).ok_or(CliError::UnknownCommand)?;
    let subject = args
        .next()
        .ok_or(CliError::MissingArgument)
        .and_then(|argument| parse_subject(&argument))?;
    let store = args
        .next()
        .ok_or(CliError::MissingArgument)
        .and_then(parse_store)?;
    let tag = parse_tag(command, args.next())?;
    if args.next().is_some() {
        return Err(CliError::UnexpectedArgument);
    }
    Ok(Invocation::Run(Request {
        command,
        subject,
        store,
        tag,
    }))
}

fn parse_subject(argument: &OsStr) -> Result<EntityId, CliError> {
    argument
        .to_str()
        .and_then(|text| Ulid::from_string(text).ok())
        .filter(|ulid| !ulid.is_nil())
        .map(EntityId::from_ulid)
        .ok_or(CliError::InvalidSubject)
}

fn parse_store(argument: OsString) -> Result<PathBuf, CliError> {
    let path = PathBuf::from(argument);
    let located = store_location(&path).map(|_| ());
    located.map(|()| path)
}

fn parse_tag(command: Command, argument: Option<OsString>) -> Result<Option<String>, CliError> {
    match (command.takes_tag(), argument) {
        (true, Some(tag)) => tag
            .into_string()
            .ok()
            .filter(|tag| !tag.is_empty() && tag.len() <= MAX_SUBJECT_FIELD_TAG_BYTES)
            .map(Some)
            .ok_or(CliError::InvalidFieldTag),
        (true, None) => Err(CliError::MissingArgument),
        (false, Some(_)) => Err(CliError::UnexpectedArgument),
        (false, None) => Ok(None),
    }
}

/// The directory and file name of the store at `store`.
///
/// # Errors
/// Returns `InvalidStorePath` when the path does not end in a UTF-8 file name,
/// as for a trailing slash.
pub fn store_location(store: &Path) -> Result<(PathBuf, &str), CliError> {
    let name = Some(store)
        .filter(|path| !path.as_os_str().as_bytes().ends_with(b"/"))
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
        .ok_or(CliError::InvalidStorePath)?;
    let directory = store
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    Ok((directory, name))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
