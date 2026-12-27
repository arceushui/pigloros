//! The setup document: what it grants a client, and the files written for a new host.

use std::{error::Error, fs, io::Write as _, path::Path};

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use super::client_folder::{read_plain_file, ConsentTerms, Manifest};

/// The Gateway's own limit for a Local Principal document.
const MAX_SETUP_BYTES: u64 = 16_384;

/// The parts of a Local Principal provisioning document that a client depends on.
#[derive(Deserialize)]
pub(crate) struct SetupDocument {
    operations: Vec<String>,
    consent: Option<SetupConsent>,
}

#[derive(Deserialize)]
struct SetupConsent {
    grants: Vec<ConsentTerms>,
}

impl SetupDocument {
    /// Read the document at `path`.
    ///
    /// # Errors
    /// Refuses a missing, linked, oversized or malformed document.
    pub(crate) fn read(path: &Path) -> Result<Self, Box<dyn Error>> {
        let text = String::from_utf8(read_plain_file(path, MAX_SETUP_BYTES)?)?;
        // The parser's message quotes the document, which holds the person's id.
        toml::from_str(&text).map_err(|_| "the setup document is not valid".into())
    }

    /// Every permission and consent `manifest` needs that this document does not grant.
    pub(crate) fn missing(&self, manifest: &Manifest) -> Vec<String> {
        let permissions = manifest
            .operations
            .iter()
            .filter(|operation| !self.operations.contains(operation))
            .map(|operation| format!("permission {operation}"));
        let consents = manifest.consents.iter().flat_map(|need| {
            need.data_categories
                .iter()
                .filter(|category| !self.grants(need, category))
                .map(|category| describe_need(need, category))
        });
        permissions.chain(consents).collect()
    }

    fn grants(&self, need: &ConsentTerms, category: &String) -> bool {
        self.consent
            .iter()
            .flat_map(|consent| &consent.grants)
            .any(|grant| {
                grant.purpose == need.purpose
                    && grant.data_categories.contains(category)
                    && (grant.export_permitted || !need.export_permitted)
                    && (grant.fork_permitted || !need.fork_permitted)
            })
    }
}

fn describe_need(need: &ConsentTerms, category: &str) -> String {
    let export = if need.export_permitted {
        " with export"
    } else {
        ""
    };
    let fork = if need.fork_permitted {
        " with Forks"
    } else {
        ""
    };
    format!("consent {} {category}{export}{fork}", need.purpose)
}

#[derive(Serialize)]
struct NewDocument<'a> {
    principal_id: String,
    trust_domain: &'static str,
    actor_entity_ids: [&'a str; 1],
    operations: &'a [String],
    governance_record_id: String,
    consent: Option<NewConsent<'a>>,
}

#[derive(Serialize)]
struct NewConsent<'a> {
    subject_entity_id: &'a str,
    grantee_entity_id: &'a str,
    grants: &'a [ConsentTerms],
}

/// Write the setup document, the world bodies file and the person's id file for a new host
/// into `directory`, with new ids, readable by their owner only.
///
/// # Errors
/// Refuses to replace a file, and returns a failed write.
pub(crate) fn write_setup_files(
    manifest: &Manifest,
    directory: &Path,
) -> Result<(), Box<dyn Error>> {
    let person = Ulid::generate().to_string();
    let consent = (!manifest.consents.is_empty()).then(|| NewConsent {
        subject_entity_id: &person,
        grantee_entity_id: &person,
        grants: &manifest.consents,
    });
    let document = toml::to_string(&NewDocument {
        principal_id: Ulid::generate().to_string(),
        trust_domain: "local",
        actor_entity_ids: [&person],
        operations: &manifest.operations,
        governance_record_id: Ulid::generate().to_string(),
        consent,
    });
    let bodies = format!("schema_version = 1\nbodies = [\"{}\"]\n", Ulid::generate());
    let person_line = format!("{person}\n");
    document
        .map_err(Box::<dyn Error>::from)
        .and_then(|document| write_private(&directory.join("local-principal.toml"), &document))
        .and_then(|()| write_private(&directory.join("world-bodies.toml"), &bodies))
        .and_then(|()| write_private(&directory.join("person-id.txt"), &person_line))
}

fn write_private(path: &Path, text: &str) -> Result<(), Box<dyn Error>> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|error| format!("{}: {error}", path.display()).into())
}
