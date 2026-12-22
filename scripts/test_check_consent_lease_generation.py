#!/usr/bin/env python3
"""Adversarial fixtures for the consent lease generation policy."""

import tempfile
import unittest
from pathlib import Path

from check_consent_lease_generation import CORE_SITE, MINT_SITE, check_source, violations

IMPORT = "use pos_consent_lease_generation::committed_lease_generation;\n"
REEXPORT = "pub use pos_consent_lease_generation::ConsentLeaseGenerationV1;\n"
LEASE = IMPORT + """
pub(crate) fn commit_gateway_consent_lease_generation(
    lease: &Lease,
) -> Result<ConsentLeaseGenerationV1, Error> {
    next_generation(lease)
}

fn next_generation(lease: &Lease) -> Result<ConsentLeaseGenerationV1, Error> {
    store(lease).map(|next| committed_lease_generation(next))
}

pub const fn key(&self) -> Key {
    self.key
}

pub fn require(expected: ConsentLeaseGenerationV1) -> Result<(), Error> {}
"""


class ConsentLeaseGenerationPolicyTests(unittest.TestCase):
    def test_the_two_allowed_files_pass(self):
        self.assertEqual(check_source(MINT_SITE, LEASE), [])
        self.assertEqual(check_source(CORE_SITE, REEXPORT), [])
        braced = "pub use pos_consent_lease_generation::{ConsentLeaseGenerationV1};"
        self.assertEqual(check_source(CORE_SITE, braced), [])
        self.assertEqual(check_source(CORE_SITE, "/// " + IMPORT), [])
        self.assertEqual(check_source(CORE_SITE, 'const DOC: &str = "committed_lease_generation";'), [])

    def test_no_other_file_names_the_constructor_or_the_crate(self):
        call = "fn f() { committed_lease_generation(value); }"
        for other in [CORE_SITE, "crates/pos-store/src/lib.rs", "apps/x/src/main.rs"]:
            for source in [call, IMPORT, REEXPORT.replace("pub use", "use")]:
                self.assertTrue(check_source(other, source), (other, source))
            self.assertEqual(check_source(other, "// " + call), [], other)

    def test_reexports_wrappers_and_aliases_are_refused(self):
        for source in [
            "pub use pos_consent_lease_generation::*;",
            "pub use ::pos_consent_lease_generation as lease;",
            "pub use {pos_consent_lease_generation::committed_lease_generation};",
            "pub(crate) use pos_consent_lease_generation::{ConsentLeaseGenerationV1, x as y};",
            "use pos_consent_lease_generation::committed_lease_generation as mint;",
            "pub extern crate pos_consent_lease_generation;",
            "forward!(pos_consent_lease_generation);",
            "fn f() { r#committed_lease_generation(value); }",
        ]:
            for site in [CORE_SITE, MINT_SITE]:
                self.assertTrue(check_source(site, source), (site, source))

    def test_the_lease_file_hands_the_type_out_only_from_the_commit(self):
        ty = "ConsentLeaseGenerationV1"
        for extra in [
            f"pub fn mint(v: NonZeroU64) -> {ty} {{ committed_lease_generation(v) }}",
            f"pub fn mint(conn: &Connection) -> Result<{ty}, Error> {{ next_generation(conn) }}",
            f"pub(crate) fn mint(v: NonZeroU64) -> {ty} {{ other(v) }}",
            f"impl Mint for X {{ fn mint() -> {ty} {{ other() }} }}",
            "pub static MINT: fn(NonZeroU64) -> u8 = committed_lease_generation;",
            "fn leak() { let _mint = committed_lease_generation; }",
            "pub fn leak() { let _ = next_generation; }",
            f"pub type Minted = {ty};",
            f"pub static HELD: Option<{ty}> = None;",
        ]:
            self.assertTrue(check_source(MINT_SITE, LEASE + extra), extra)
        for before, after in [
            ("pub(crate) fn commit", "pub fn commit"),
            ("fn next_generation(lease: &Lease)", "pub(crate) fn next_generation(lease: &Lease)"),
        ]:
            self.assertTrue(check_source(MINT_SITE, LEASE.replace(before, after)), after)

    def test_identifier_building_macros_are_refused_in_the_dependants(self):
        source = "paste::paste! { fn f() { [<committed_ lease_generation>](v); } }"
        self.assertTrue(check_source("crates/pos-store/src/lib.rs", source))
        self.assertTrue(check_source(CORE_SITE, "concat_idents!(committed_, lease_generation)(v);"))
        self.assertEqual(check_source("apps/x/src/main.rs", source), [])

    def test_only_the_core_and_the_store_depend_on_the_crate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            own = '[dependencies]\npos-consent-lease-generation = { path = "x" }\n'
            for name in ["crates/pos-core", "crates/pos-store"]:
                (root / name).mkdir(parents=True)
                (root / name / "Cargo.toml").write_text(own)
            self.assertEqual(violations(root), [])
            (root / "apps/x").mkdir(parents=True)
            manifest = root / "apps/x/Cargo.toml"
            for text in [
                own,
                '[dev-dependencies]\nlease = { package = "pos-consent-lease-generation", path = "x" }\n',
                "[target.'cfg(unix)'.build-dependencies]\npos-consent-lease-generation = { path = \"x\" }\n",
                '[workspace.dependencies]\npos-consent-lease-generation = { path = "x" }\n',
            ]:
                manifest.write_text(text)
                self.assertEqual(len(violations(root)), 1, text)
            manifest.unlink()
            store = root / "crates/pos-store/Cargo.toml"
            for text in [
                '[dependencies]\nlease = { package = "pos-consent-lease-generation", path = "x" }\n',
                own + 'paste = "1"\n',
            ]:
                store.write_text(text)
                self.assertEqual(len(violations(root)), 1, text)


if __name__ == "__main__":
    unittest.main()
