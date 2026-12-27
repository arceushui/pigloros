//! What `pos web check` and `pos web setup-files` print.

#![forbid(unsafe_code)]

use std::{error::Error, fs, path::Path, process::Command};

type TestResult = Result<(), Box<dyn Error>>;

fn pos_web(args: &[&str]) -> Result<(bool, String), Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_pos"))
        .arg("web")
        .args(args)
        .output()?;
    Ok((output.status.success(), String::from_utf8(output.stdout)?))
}

#[test]
fn check_names_the_release_the_digest_and_each_missing_grant() -> TestResult {
    let client = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/web/client");
    let digest = blake3::hash(&fs::read(client.join("manifest.json"))?);
    let header =
        format!("client stand-in-1, tested with Gateway release 0.1.0\nmanifest digest {digest}\n");
    let client = client.to_str().ok_or("UTF-8 client path")?;
    let out = tempfile::tempdir()?;
    let document = out.path().join("local-principal.toml");
    let out = out.path().to_str().ok_or("UTF-8 directory path")?;
    let document = document.to_str().ok_or("UTF-8 document path")?;

    assert_eq!(
        pos_web(&["setup-files", client, "--out", out])?,
        (true, header.clone())
    );
    assert_eq!(
        pos_web(&["check", client, "--setup", document])?,
        (true, header.clone())
    );

    fs::write(document, "operations = [\"session.read\"]")?;
    let missing = "missing permission scenario-room.create\n\
                   missing permission scenario-room.read\n\
                   missing consent operation scenario-room\n";
    assert_eq!(
        pos_web(&["check", client, "--setup", document])?,
        (false, format!("{header}{missing}"))
    );
    Ok(())
}
