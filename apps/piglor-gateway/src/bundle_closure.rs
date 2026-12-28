//! The Air-Gapped bundle closure: a folder whose `manifest.json` lists every
//! other file in it, and the check that the folder is exactly that.
//!
//! The check keeps digests only. It opens the folder once, and everything
//! below it from that open folder, one path part at a time, without following
//! a link and without waiting for a writer of a named pipe.

use std::path::Path;

#[cfg(target_os = "linux")]
mod walk;

/// Why a bundle closure was refused, naming the file.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the Air-Gapped bundle closure is refused: {path}: {reason}")]
pub struct BundleClosureErrorV1 {
    /// The file or folder, as the manifest or the command names it.
    pub path: String,
    /// The broken rule.
    pub reason: &'static str,
}

/// A closure whose folder matched its manifest when it was read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBundleClosureV1 {
    /// BLAKE3 of the exact bytes of `manifest.json`: the closure digest.
    pub manifest_digest: [u8; 32],
    /// The manifest's `bundle_version`, a label that proves nothing.
    pub bundle_version: String,
    /// BLAKE3 of every listed file, in the manifest's order.
    pub member_digests: Vec<[u8; 32]>,
}

fn refused(path: impl Into<String>, reason: &'static str) -> BundleClosureErrorV1 {
    BundleClosureErrorV1 {
        path: path.into(),
        reason,
    }
}

/// Read and check the closure folder at `root`.
///
/// # Errors
/// Refuses a manifest that breaks a rule, a missing, extra or changed file, a
/// folder without a listed file, and any link, file with a second hard link or
/// special file.
pub fn verify_bundle_closure(
    root: &Path,
) -> Result<VerifiedBundleClosureV1, BundleClosureErrorV1> {
    #[cfg(target_os = "linux")]
    {
        walk::verify(root)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(refused(
            root.display().to_string(),
            "can be checked on Linux only",
        ))
    }
}
