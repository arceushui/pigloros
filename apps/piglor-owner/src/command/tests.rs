use std::os::unix::ffi::OsStringExt;

use super::*;

const SUBJECT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

fn parse_strs(args: &[&str]) -> Result<Invocation, CliError> {
    parse(args.iter().map(OsString::from))
}

fn run(args: &[&str]) -> Result<Request, CliError> {
    parse_strs(args).and_then(|invocation| match invocation {
        Invocation::Run(request) => Ok(request),
        Invocation::Help => Err(CliError::MissingCommand),
    })
}

#[test]
fn each_command_parses_with_its_arguments() -> Result<(), CliError> {
    for (name, command, tag) in [
        ("enroll", Command::Enroll, None),
        ("write-field", Command::WriteField, Some("note")),
        ("read-field", Command::ReadField, Some("note")),
        ("grant-consent", Command::GrantConsent, None),
        ("rotate", Command::Rotate, None),
        ("destroy", Command::Destroy, None),
    ] {
        let mut args = vec![name, SUBJECT, "/var/store.db"];
        args.extend(tag);
        let request = run(&args)?;
        assert_eq!(request.command, command);
        assert_eq!(request.store, PathBuf::from("/var/store.db"));
        assert_eq!(request.tag.as_deref(), tag);
        assert_eq!(
            request.subject.inner(),
            Ulid::from_string(SUBJECT).map_err(|_| CliError::InvalidSubject)?
        );
        assert_eq!(
            request.subject_id().as_bytes(),
            &request.subject.inner().to_bytes()
        );
    }
    Ok(())
}

#[test]
fn help_is_only_the_sole_argument() {
    assert_eq!(parse_strs(&["--help"]), Ok(Invocation::Help));
    assert_eq!(
        parse_strs(&["--help", "enroll"]),
        Err(CliError::UnexpectedArgument)
    );
    assert!(HELP.starts_with("usage: piglor-owner"));
}

#[test]
fn usage_errors_name_the_first_problem() {
    let long = "t".repeat(MAX_SUBJECT_FIELD_TAG_BYTES + 1);
    let nil = "00000000000000000000000000";
    for (args, expected) in [
        (vec![], CliError::MissingCommand),
        (vec!["unlock"], CliError::UnknownCommand),
        (vec!["--flag"], CliError::UnknownCommand),
        (vec!["enroll"], CliError::MissingArgument),
        (vec!["enroll", SUBJECT], CliError::MissingArgument),
        (vec!["enroll", "subject", "s.db"], CliError::InvalidSubject),
        (vec!["enroll", nil, "s.db"], CliError::InvalidSubject),
        (vec!["enroll", SUBJECT, "/"], CliError::InvalidStorePath),
        (
            vec!["enroll", SUBJECT, "s.db", "x"],
            CliError::UnexpectedArgument,
        ),
        (
            vec!["grant-consent", SUBJECT, "s.db", "x"],
            CliError::UnexpectedArgument,
        ),
        (
            vec!["rotate", SUBJECT, "s.db", "x"],
            CliError::UnexpectedArgument,
        ),
        (
            vec!["destroy", SUBJECT, "s.db", "x"],
            CliError::UnexpectedArgument,
        ),
        (
            vec!["write-field", SUBJECT, "s.db"],
            CliError::MissingArgument,
        ),
        (
            vec!["read-field", SUBJECT, "s.db", ""],
            CliError::InvalidFieldTag,
        ),
        (
            vec!["read-field", SUBJECT, "s.db", long.as_str()],
            CliError::InvalidFieldTag,
        ),
        (
            vec!["read-field", SUBJECT, "s.db", "a", "b"],
            CliError::UnexpectedArgument,
        ),
    ] {
        assert_eq!(parse_strs(&args), Err(expected), "{args:?}");
    }
}

#[test]
fn a_tag_of_the_longest_length_and_non_utf8_arguments() {
    let longest = "t".repeat(MAX_SUBJECT_FIELD_TAG_BYTES);
    assert!(run(&["write-field", SUBJECT, "s.db", &longest]).is_ok());
    let bad = OsString::from_vec(vec![0xff]);
    let args = |third: OsString, fourth: Option<OsString>| {
        let mut all = vec![
            OsString::from("write-field"),
            OsString::from(SUBJECT),
            third,
        ];
        all.extend(fourth);
        parse(all)
    };
    assert_eq!(args(bad.clone(), None), Err(CliError::InvalidStorePath));
    assert_eq!(
        args(OsString::from("s.db"), Some(bad)),
        Err(CliError::InvalidFieldTag)
    );
    assert_eq!(
        parse([OsString::from_vec(vec![0xff])]),
        Err(CliError::UnknownCommand)
    );
    assert_eq!(
        parse([OsString::from("enroll"), OsString::from_vec(vec![0xff])]),
        Err(CliError::InvalidSubject)
    );
}

#[test]
fn the_store_location_splits_directory_and_name() {
    assert_eq!(
        store_location(Path::new("/var/lib/s.db")),
        Ok((PathBuf::from("/var/lib"), "s.db"))
    );
    assert_eq!(
        store_location(Path::new("s.db")),
        Ok((PathBuf::from("."), "s.db"))
    );
    for refused in ["/", "dir/s.db/", "dir/s.db//", "dir/.."] {
        assert_eq!(
            store_location(Path::new(refused)),
            Err(CliError::InvalidStorePath),
            "{refused}"
        );
    }
    let request = run(&["enroll", SUBJECT, "secret.db"]).map_err(|_| ());
    assert_eq!(
        format!("{request:?}"),
        "Ok(Request { command: Enroll, .. })"
    );
}
