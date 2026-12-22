#!/usr/bin/env python3
"""Adversarial fixtures for the consent lease generation policy."""

import tempfile
import unittest
from pathlib import Path

from check_consent_lease_generation import MINT_SITE, check_source, violations

CALL = "fn f() { committed_lease_generation(value); }"


class ConsentLeaseGenerationPolicyTests(unittest.TestCase):
    def test_only_the_lease_file_names_the_constructor(self):
        self.assertEqual(check_source(MINT_SITE, CALL), [])
        for other in ["crates/pos-core/src/consent_authority.rs", "crates/pos-store/src/lib.rs", "apps/x/src/main.rs"]:
            self.assertTrue(check_source(other, CALL), other)
            self.assertEqual(check_source(other, "// " + CALL), [], other)

    def test_only_the_type_is_reexported(self):
        path = "crates/pos-core/src/consent_authority.rs"
        self.assertEqual(check_source(path, "pub use pos_consent_lease_generation::ConsentLeaseGenerationV1;"), [])
        for source in [
            "pub use pos_consent_lease_generation::*;",
            "pub use ::pos_consent_lease_generation as lease;",
            "pub(crate) use pos_consent_lease_generation::{ConsentLeaseGenerationV1, x as y};",
            "pub extern crate pos_consent_lease_generation;",
        ]:
            self.assertTrue(check_source(path, source), source)

    def test_only_the_core_and_the_store_depend_on_the_crate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ["crates/pos-core", "crates/pos-store"]:
                (root / name).mkdir(parents=True)
                (root / name / "Cargo.toml").write_text('[dependencies]\npos-consent-lease-generation = { path = "x" }\n')
            self.assertEqual(violations(root), [])
            (root / "apps/x").mkdir(parents=True)
            manifest = root / "apps/x/Cargo.toml"
            for text in [
                '[dependencies]\npos-consent-lease-generation = { path = "x" }\n',
                '[dev-dependencies]\nlease = { package = "pos-consent-lease-generation", path = "x" }\n',
                "[target.'cfg(unix)'.build-dependencies]\npos-consent-lease-generation = { path = \"x\" }\n",
                '[workspace.dependencies]\npos-consent-lease-generation = { path = "x" }\n',
            ]:
                manifest.write_text(text)
                self.assertEqual(len(violations(root)), 1, text)


if __name__ == "__main__":
    unittest.main()
