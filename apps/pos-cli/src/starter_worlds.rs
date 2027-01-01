//! Curated starter-world gallery, RFC 8949 section 4.2.1 template digest
//! verification, deterministic placeholder binding, and `DraftBundleV1`
//! schema validation.
//!
//! All bundled starter worlds are static example templates with explicit
//! `starter-template` provenance. This module performs zero network calls and
//! holds no mutating Gateway HTTP client code.

pub(crate) mod bind;
pub(crate) mod cbor;
mod cli;
pub(crate) mod draft_bundle;
pub(crate) mod template;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::{error::Error, fmt};

use template::{parse_and_verify_template, StarterWorldTemplate};

/// Dispatch `pos starter-worlds <subcommand>`.
///
/// # Errors
/// Returns a usage string or a typed starter-world verification/binding error.
pub(crate) fn handle_cli(args: &[String]) -> Result<(), Box<dyn Error>> {
    cli::handle_cli(args)
}

/// Structured fail-closed error returned by starter-world verification and
/// binding operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StarterWorldError {
    code: &'static str,
    detail: String,
}

impl StarterWorldError {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    pub(crate) const fn code(&self) -> &'static str {
        self.code
    }

    pub(crate) fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for StarterWorldError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl Error for StarterWorldError {}

struct BundledTemplateSpec {
    template_id: &'static str,
    title: &'static str,
    summary: &'static str,
    raw_json: &'static str,
}

impl BundledTemplateSpec {
    fn load(&self) -> Result<GalleryEntry, StarterWorldError> {
        parse_and_verify_template(self.raw_json.as_bytes()).map(|template| GalleryEntry {
            title: self.title,
            summary: self.summary,
            raw_json: self.raw_json,
            template,
        })
    }
}

const BUNDLED_TEMPLATES: [BundledTemplateSpec; 4] = [
    BundledTemplateSpec {
        template_id: "housing-zoning-reform",
        title: "Local Housing and Transit Zoning Reform",
        summary: "Compare mixed-use transit infill, inclusionary overlays, and single-family caps across coupled civic trust, opinion, and housing economy areas.",
        raw_json: include_str!("../starter-worlds/housing-zoning-reform.json"),
    },
    BundledTemplateSpec {
        template_id: "town-resource-price-shock",
        title: "Town Energy and Resource Price Shock",
        summary: "Compare municipal reserve release, targeted rebates, and full price pass-through during a multi-tick supply shock.",
        raw_json: include_str!("../starter-worlds/town-resource-price-shock.json"),
    },
    BundledTemplateSpec {
        template_id: "civic-trust-misinformation",
        title: "Civic Trust and Misinformation Cascade",
        summary: "Compare verifiable open audit briefs, facilitated neighborhood forums, and passive waiting under a rumor cascade.",
        raw_json: include_str!("../starter-worlds/civic-trust-misinformation.json"),
    },
    BundledTemplateSpec {
        template_id: "community-rule-change",
        title: "Community Commons Rule Change",
        summary: "Compare cooperative access quotas, tiered fees, and rotating stewardship for a shared community resource.",
        raw_json: include_str!("../starter-worlds/community-rule-change.json"),
    },
];

/// One verified curated starter world from the offline gallery.
#[derive(Clone, Debug)]
struct GalleryEntry {
    title: &'static str,
    summary: &'static str,
    raw_json: &'static str,
    template: StarterWorldTemplate,
}

/// Load and digest-verify every bundled starter world in the gallery.
fn list_gallery() -> Result<Vec<GalleryEntry>, StarterWorldError> {
    BUNDLED_TEMPLATES
        .iter()
        .map(BundledTemplateSpec::load)
        .collect()
}

/// Look up and verify one bundled starter world by `template_id`.
fn find_bundled_template(template_id: &str) -> Result<GalleryEntry, StarterWorldError> {
    let spec = BUNDLED_TEMPLATES
        .iter()
        .find(|entry| entry.template_id == template_id)
        .ok_or_else(|| {
            StarterWorldError::new(
                "unknown-template",
                format!("unknown starter world template: {template_id}"),
            )
        })?;
    spec.load()
}
