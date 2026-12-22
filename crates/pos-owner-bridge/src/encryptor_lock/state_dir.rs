use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateDirVariable {
    XdgStateHome,
    Home,
}

impl fmt::Display for StateDirVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::XdgStateHome => "XDG_STATE_HOME",
            Self::Home => "HOME",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum StateDirError {
    #[error("neither a non-empty XDG_STATE_HOME nor HOME is set")]
    Unset,
    #[error("{0} is not an absolute path")]
    NotAbsolute(StateDirVariable),
}

/// The directory the owner state leaf `pigloros` is resolved from.
///
/// The two cases are opened differently: a given directory is followed as it
/// is, and only the leaf is opened without following a symlink; below a home
/// directory, `.local`, `state` and the leaf are each opened that way.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnerStateBase {
    /// A state directory, which holds the leaf.
    Directory(PathBuf),
    /// A home directory, which holds `.local/state` and the leaf below it.
    Home(PathBuf),
}

impl OwnerStateBase {
    /// The owner state leaf.
    #[must_use]
    pub fn leaf(&self) -> PathBuf {
        match self {
            Self::Directory(directory) => directory.join("pigloros"),
            Self::Home(home) => home.join(".local/state/pigloros"),
        }
    }
}

/// # Errors
/// `Unset` when neither a non-empty `XDG_STATE_HOME` nor `HOME` is given;
/// `NotAbsolute` when the selected value is relative or `HOME` is empty.
pub fn owner_state_base(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<OwnerStateBase, StateDirError> {
    let xdg = xdg_state_home.filter(|value| !value.is_empty());
    match (xdg, home) {
        (Some(xdg), _) => absolute(xdg, StateDirVariable::XdgStateHome)
            .map(|path| OwnerStateBase::Directory(path.to_path_buf())),
        (None, Some(home)) => absolute(home, StateDirVariable::Home)
            .map(|path| OwnerStateBase::Home(path.to_path_buf())),
        (None, None) => Err(StateDirError::Unset),
    }
}

fn absolute(value: &OsStr, variable: StateDirVariable) -> Result<&Path, StateDirError> {
    let path = Path::new(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(StateDirError::NotAbsolute(variable))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{owner_state_base, OwnerStateBase, StateDirError, StateDirVariable};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    fn owner_state_dir(
        xdg_state_home: Option<&OsStr>,
        home: Option<&OsStr>,
    ) -> Result<PathBuf, StateDirError> {
        owner_state_base(xdg_state_home, home).map(|base| base.leaf())
    }

    fn os(value: &str) -> &OsStr {
        OsStr::new(value)
    }

    #[test]
    fn xdg_state_home_selects_pigloros_below_it() {
        assert_eq!(
            owner_state_dir(Some(os("/x/state")), None),
            Ok(PathBuf::from("/x/state/pigloros"))
        );
    }

    #[test]
    fn xdg_state_home_wins_over_home() {
        assert_eq!(
            owner_state_dir(Some(os("/x/state")), Some(os("/home/u"))),
            Ok(PathBuf::from("/x/state/pigloros"))
        );
    }

    #[test]
    fn home_selects_the_default_state_location() {
        assert_eq!(
            owner_state_dir(None, Some(os("/home/u"))),
            Ok(PathBuf::from("/home/u/.local/state/pigloros"))
        );
    }

    #[test]
    fn trailing_slash_does_not_double_the_separator() {
        assert_eq!(
            owner_state_dir(Some(os("/x/state/")), None),
            Ok(PathBuf::from("/x/state/pigloros"))
        );
        assert_eq!(
            owner_state_dir(None, Some(os("/home/u/"))),
            Ok(PathBuf::from("/home/u/.local/state/pigloros"))
        );
    }

    #[test]
    fn the_variable_that_resolves_the_state_selects_how_it_is_opened() {
        assert_eq!(
            owner_state_base(Some(os("/x/state")), Some(os("/home/u"))),
            Ok(OwnerStateBase::Directory(PathBuf::from("/x/state")))
        );
        assert_eq!(
            owner_state_base(Some(os("")), Some(os("/home/u"))),
            Ok(OwnerStateBase::Home(PathBuf::from("/home/u")))
        );
    }

    #[test]
    fn both_unset_fails_closed() {
        assert_eq!(owner_state_dir(None, None), Err(StateDirError::Unset));
    }

    #[test]
    fn empty_xdg_state_home_counts_as_unset() {
        assert_eq!(
            owner_state_dir(Some(os("")), Some(os("/home/u"))),
            Ok(PathBuf::from("/home/u/.local/state/pigloros"))
        );
        assert_eq!(
            owner_state_dir(Some(os("")), Some(os("home/u"))),
            Err(StateDirError::NotAbsolute(StateDirVariable::Home))
        );
        assert_eq!(
            owner_state_dir(Some(os("")), None),
            Err(StateDirError::Unset)
        );
    }

    #[test]
    fn relative_xdg_state_home_fails_closed_even_with_a_valid_home() {
        let expected = Err(StateDirError::NotAbsolute(StateDirVariable::XdgStateHome));
        assert_eq!(
            owner_state_dir(Some(os("state")), Some(os("/home/u"))),
            expected
        );
        assert_eq!(
            owner_state_dir(Some(os("./state")), Some(os("/home/u"))),
            expected
        );
    }

    #[test]
    fn empty_or_relative_home_fails_closed() {
        let expected = Err(StateDirError::NotAbsolute(StateDirVariable::Home));
        assert_eq!(owner_state_dir(None, Some(os(""))), expected);
        assert_eq!(owner_state_dir(None, Some(os("home/u"))), expected);
    }

    #[test]
    fn non_utf8_absolute_values_are_kept_byte_for_byte() {
        let xdg = OsStr::from_bytes(b"/x/\xff");
        let xdg_want = PathBuf::from(OsStr::from_bytes(b"/x/\xff/pigloros"));
        assert_eq!(owner_state_dir(Some(xdg), None), Ok(xdg_want));
        let home = OsStr::from_bytes(b"/h/\xfe");
        let home_want = PathBuf::from(OsStr::from_bytes(b"/h/\xfe/.local/state/pigloros"));
        assert_eq!(owner_state_dir(None, Some(home)), Ok(home_want));
    }

    #[test]
    fn non_utf8_relative_value_fails_closed() {
        assert_eq!(
            owner_state_dir(Some(OsStr::from_bytes(b"\xff")), None),
            Err(StateDirError::NotAbsolute(StateDirVariable::XdgStateHome))
        );
    }

    #[test]
    fn errors_render_a_message() {
        assert_eq!(
            StateDirError::Unset.to_string(),
            "neither a non-empty XDG_STATE_HOME nor HOME is set"
        );
        assert_eq!(
            StateDirError::NotAbsolute(StateDirVariable::Home).to_string(),
            "HOME is not an absolute path"
        );
        assert_eq!(
            StateDirError::NotAbsolute(StateDirVariable::XdgStateHome).to_string(),
            "XDG_STATE_HOME is not an absolute path"
        );
    }
}
