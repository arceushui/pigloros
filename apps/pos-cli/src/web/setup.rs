//! The setup document: what it grants a client, and the files written for a new host.

use std::{error::Error, fs, path::Path};

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use super::client_folder::{read_plain_file, resolve_folder, ConsentTerms, Manifest};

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
    /// Refuses a missing, linked, oversized or malformed document, and one that others than
    /// its owner can use or that belongs to neither this user nor root.
    pub(crate) fn read(path: &Path) -> Result<Self, Box<dyn Error>> {
        let shown = path.display();
        let (bytes, metadata) = resolve_folder(path)
            .map_err(|error| Box::<dyn Error>::from(format!("{shown}: {error}")))
            .and_then(|resolved| read_plain_file(&resolved, MAX_SETUP_BYTES))?;
        if !kept_private(&metadata) {
            let refusal = "must be yours or root's, with no permission for anyone else";
            return Err(format!("{shown} {refusal}").into());
        }
        let text = String::from_utf8(bytes)?;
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

/// Whether a file of `mode` that `owner` owns is closed to everyone else, and `owner` is
/// `user` or root.
#[cfg(unix)]
pub(crate) fn owner_only(mode: u32, owner: u32, user: Option<u32>) -> bool {
    // No bit for group or others: the low six bits are zero.
    mode.is_multiple_of(0o100) && (owner == 0 || user == Some(owner))
}

/// Whether `metadata` is of a file that only its owner, this user or root, can use.
fn kept_private(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // Linux gives a process's own directory to its effective user.
        let user = fs::metadata("/proc/self").ok().map(|own| own.uid());
        owner_only(metadata.mode(), metadata.uid(), user)
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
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
    #[cfg(unix)]
    {
        use std::io::Write as _;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(|error| format!("{}: {error}", path.display()).into())
    }
    #[cfg(not(unix))]
    {
        let _ = text;
        Err(format!("{}: a private file is written on Unix only", path.display()).into())
    }
}
