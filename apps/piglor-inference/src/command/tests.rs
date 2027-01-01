//! What the command takes, and what it refuses before it serves.

use std::error::Error;
use std::fs::{self, Permissions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use pos_crypto::resident::channel::{
    resident_channel_frame_length_v1, resident_channel_frame_v1, ResidentChannelAnswerV1,
    ResidentChannelRequestV1,
};
use rustix::process::{dumpable_behavior, geteuid, getrlimit, DumpableBehavior, Resource, Rlimit};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn private(mode: u32) -> io::Result<TempDir> {
    let directory = tempfile::tempdir()?;
    fs::set_permissions(directory.path(), Permissions::from_mode(mode))?;
    Ok(directory)
}

fn arguments(given: &[&str]) -> Vec<OsString> {
    given.iter().map(OsString::from).collect()
}

fn credential(directory: &Path, name: &str, bytes: &[u8]) -> TestResult {
    let path = directory.join(name);
    fs::write(&path, bytes)?;
    fs::set_permissions(path, Permissions::from_mode(0o400))?;
    Ok(())
}

struct Places {
    state: TempDir,
    run: TempDir,
    other: TempDir,
}

impl Places {
    fn new() -> TestResult<Self> {
        Ok(Self {
            state: private(0o700)?,
            run: private(0o750)?,
            other: private(0o700)?,
        })
    }

    /// A host whose Gateway runs as the user of this test.
    fn host(&self) -> TestResult<InferenceHostV1> {
        let users = self.other.path().join("passwd");
        let uid = geteuid().as_raw();
        fs::write(
            &users,
            format!("root:x:0:0::/:/bin/sh\ntown:x:{uid}:7::/:\n"),
        )?;
        Ok(InferenceHostV1 {
            credential_directory: None,
            state_directory: self.state.path().to_path_buf(),
            gateway_state_directory: self.other.path().to_path_buf(),
            socket: self.run.path().join("keys.sock"),
            status_file: self.run.path().join("keys.status.v1"),
            binding_note: self.other.path().join("binding"),
            users,
            gateway_user: "town".to_owned(),
        })
    }
}

fn refused(given: &[&str], host: &InferenceHostV1) -> String {
    serve(&arguments(given), host).to_string()
}

#[test]
fn the_command_serves_with_or_without_a_second_place() -> TestResult {
    assert_eq!(second_place(&arguments(&["serve"]))?, None);
    assert_eq!(
        second_place(&arguments(&["serve", "--second-place", "/mnt/keys"]))?,
        Some(PathBuf::from("/mnt/keys"))
    );
    for wrong in [
        &[][..],
        &["status"][..],
        &["serve", "--second-place"][..],
        &["serve", "--second-place", "keys"][..],
        &["serve", "--other", "/mnt/keys"][..],
        &["status", "--second-place", "/mnt/keys"][..],
        &["serve", "--second-place", "/mnt/keys", "more"][..],
    ] {
        let found = second_place(&arguments(wrong));
        assert!(matches!(found, Err(InferenceErrorV1::Usage)), "{wrong:?}");
    }
    Ok(())
}

#[test]
fn the_installed_places_are_the_services_own() {
    let host = InferenceHostV1::from_environment();
    assert_eq!(
        host.state_directory,
        Path::new("/var/lib/pigloros-inference")
    );
    assert_eq!(host.socket, Path::new("/run/pigloros-inference/keys.sock"));
    assert_eq!(host.gateway_user, "pigloros");
}

#[test]
fn the_file_key_is_the_only_credential_or_there_is_none() -> TestResult {
    assert_eq!(file_key(None)?, None);
    let directory = private(0o700)?;
    assert_eq!(file_key(Some(&directory.path().join("none")))?, None);
    assert_eq!(file_key(Some(directory.path()))?, None);
    let name = PROVENANCE_KEYS_CREDENTIAL_NAME;
    credential(directory.path(), name, &[7; 32])?;
    assert_eq!(
        file_key(Some(directory.path()))?,
        Some(Zeroizing::new([7; 32]))
    );
    credential(directory.path(), "pigloros.resident-keys", &[7; 32])?;
    assert!(file_key(Some(directory.path())).is_err());

    for (name, length) in [(name, 31), (name, 33), ("pigloros.resident-keys", 32)] {
        let directory = private(0o700)?;
        credential(directory.path(), name, &vec![7; length])?;
        assert!(file_key(Some(directory.path())).is_err(), "{name} {length}");
    }
    Ok(())
}

#[test]
fn a_service_that_cannot_start_says_why() -> TestResult {
    let places = Places::new()?;
    let host = places.host()?;
    assert!(refused(&[], &host).starts_with("usage: "));

    let nobody = InferenceHostV1 {
        gateway_user: "nobody-here".to_owned(),
        ..host.clone()
    };
    assert_eq!(
        refused(&["serve"], &nobody),
        "this host has no user nobody-here for the Gateway"
    );
    let no_users = InferenceHostV1 {
        users: places.other.path().join("none"),
        ..host.clone()
    };
    assert!(refused(&["serve"], &no_users).starts_with("this host has no user town"));

    let open = private(0o755)?;
    let open_credentials = InferenceHostV1 {
        credential_directory: Some(open.path().to_path_buf()),
        ..host
    };
    assert!(refused(&["serve"], &open_credentials).contains("pigloros.provenance-keys is refused"));

    // The process was closed to crash reports before any of this was read.
    assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable));
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    assert_eq!(getrlimit(Resource::Core), none);
    Ok(())
}

#[test]
fn the_socket_needs_a_directory_of_the_services_own_and_a_free_name() -> TestResult {
    let places = Places::new()?;
    for mode in [0o700, 0o755, 0o770, 0o2750] {
        let directory = private(mode)?;
        let refused = bind(&directory.path().join("keys.sock"));
        let kind = refused.err().map(|error| error.kind());
        assert_eq!(kind, Some(io::ErrorKind::PermissionDenied), "{mode:o}");
    }
    let link = places.other.path().join("run");
    symlink(places.run.path(), &link)?;
    assert!(bind(&link.join("keys.sock")).is_err());
    assert!(bind(&places.other.path().join("none/keys.sock")).is_err());

    let host = places.host()?;
    fs::write(&host.socket, b"taken")?;
    assert!(refused(&["serve"], &host).starts_with("the socket can't be used: "));
    assert_eq!(fs::read(&host.socket)?, b"taken");
    Ok(())
}

#[test]
fn a_user_is_found_by_the_whole_name() {
    let table =
        "pig:x:5:5::/:\npigloros-inference:x:6:6::/:\npigloros:x:7:8::/:\nbad:x\nworse:x:y:1\n";
    assert_eq!(user_id(table, "pigloros"), Some(7));
    for missing in ["piglor", "bad", "worse", ""] {
        assert_eq!(user_id(table, missing), None, "{missing}");
    }
}

#[test]
fn a_prepared_service_answers_on_its_socket() -> TestResult {
    let places = Places::new()?;
    let host = places.host()?;
    let socket = host.socket.clone();
    thread::spawn(move || serve(&arguments(&["serve"]), &host));
    let deadline = Instant::now() + Duration::from_mins(1);
    let mut stream = loop {
        match UnixStream::connect(&socket) {
            Ok(stream) => break stream,
            Err(error) if Instant::now() > deadline => return Err(error.into()),
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    };
    let request = ResidentChannelRequestV1::Start.to_bytes()?;
    stream.write_all(&resident_channel_frame_v1(&request)?)?;
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let mut document = vec![0; resident_channel_frame_length_v1(prefix)?];
    stream.read_exact(&mut document)?;
    assert_eq!(
        ResidentChannelAnswerV1::from_bytes(&document)?,
        ResidentChannelAnswerV1::Missing
    );
    Ok(())
}
