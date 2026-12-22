#!/usr/bin/env python3
"""Adversarial fixtures for the consent lease generation policy."""

import tempfile
import unittest
from pathlib import Path

from check_consent_lease_generation import (
    CORE_SITE,
    HOME,
    LEAF_CODE,
    LEAF_SOURCE,
    MINT_SITE,
    check_source,
    violations,
)

TY = "ConsentLeaseGenerationV1"
CRATE = "pos_consent_lease_generation"
REEXPORT = f"pub use {CRATE}::{TY};\n"
IMPORT = f"use {CRATE}::committed_lease_generation;\n"
LEASE = IMPORT + f"""use pos_core::{{{TY}, CoreError}};

pub(crate) fn commit_gateway_consent_lease_generation(
    lease: &Lease,
) -> Result<{TY}, Error> {{
    next_generation(lease)
}}

fn next_generation(lease: &Lease) -> Result<{TY}, Error> {{
    store(lease).map(|next| committed_lease_generation(next))
}}

pub fn require_current_consent_lease_generation(expected: {TY}) -> Result<(), Error> {{}}

pub const fn key(&self) -> Key {{
    self.key
}}
"""
OWN = 'pos-consent-lease-generation = { path = "../pos-consent-lease-generation" }\n'
MANIFESTS = {
    "Cargo.toml": f'[workspace]\nmembers = ["{HOME}"]\n',
    "crates/pos-core/Cargo.toml": "[dependencies]\n" + OWN,
    "crates/pos-store/Cargo.toml": "[dependencies]\n" + OWN,
    f"{HOME}/Cargo.toml": '[package]\nname = "pos-consent-lease-generation"\n',
}


def tree(directory: str) -> Path:
    """A minimal tree that passes."""
    root = Path(directory)
    contents = {**MANIFESTS, CORE_SITE: REEXPORT, MINT_SITE: LEASE, LEAF_SOURCE: LEAF_CODE}
    for name, text in contents.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


class ConsentLeaseGenerationPolicyTests(unittest.TestCase):
    def assert_refused(self, name: str, text: str) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = tree(directory)
            self.assertEqual(violations(root), [])
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
            self.assertTrue(violations(root), (name, text))

    def test_the_two_allowed_files_pass(self):
        self.assertEqual(check_source(MINT_SITE, LEASE), [])
        self.assertEqual(check_source(CORE_SITE, REEXPORT), [])
        braced = f"pub use {CRATE}::{{{TY}}};"
        self.assertEqual(check_source(CORE_SITE, braced), [])
        self.assertEqual(check_source(CORE_SITE, "/// " + IMPORT + REEXPORT), [])
        documented = REEXPORT + 'const DOC: &str = "committed_lease_generation";'
        self.assertEqual(check_source(CORE_SITE, documented), [])

    def test_no_other_file_names_the_constructor_or_the_crate(self):
        call = "fn f() { committed_lease_generation(value); }"
        for other in ["crates/pos-store/src/lib.rs", "apps/x/src/main.rs", "a/target/x.rs"]:
            for source in [call, IMPORT, f"use {CRATE}::{TY};"]:
                self.assertTrue(check_source(other, source), (other, source))
            self.assertEqual(check_source(other, "// " + call), [], other)

    def test_every_route_to_a_reexport_is_refused(self):
        for source in [
            f"pub use {CRATE}::*;",
            f"use {CRATE} as g; pub use g::*;",
            f"extern crate {CRATE} as g; pub use g;",
            f"pub extern crate {CRATE};",
            f"pub use ::{CRATE} as lease;",
            f"pub use {{{CRATE}::committed_lease_generation}};",
            f"pub use {{std::fmt, {CRATE}::{{self as g}}}};",
            f"pub(crate) use {CRATE}::{{{TY}, committed_lease_generation as mint}};",
            f"use r#{CRATE}::r#committed_lease_generation;",
            f"forward!({CRATE});",
            "fn f() { r#committed_lease_generation(value); }",
        ]:
            self.assertTrue(check_source(CORE_SITE, REEXPORT + source), source)
            self.assertTrue(check_source(MINT_SITE, LEASE + source), source)
            self.assertTrue(check_source("crates/pos-store/src/lib.rs", source), source)

    def test_the_lease_file_hands_the_type_out_only_from_the_commit(self):
        for extra in [
            f"pub fn mint(v: NonZeroU64) -> {TY} {{ committed_lease_generation(v) }}",
            f"pub fn mint(conn: &Connection) -> Result<{TY}, Error> {{ next_generation(conn) }}",
            f"pub(crate) fn mint(v: NonZeroU64) -> {TY} {{ other(v) }}",
            f"impl Mint for X {{ fn mint() -> {TY} {{ other() }} }}",
            f"impl Mint for X {{ type Out = {TY}; }}",
            f"pub struct Wrap(pub {TY});",
            f"pub type Minted = {TY};",
            f"pub static HELD: Option<{TY}> = None;",
            "pub use self::commit_gateway_consent_lease_generation as mint;",
            "pub use self::*;",
            "pub static MINT: fn(NonZeroU64) -> u8 = committed_lease_generation;",
            "fn leak() { let _mint = committed_lease_generation; }",
            "pub fn leak() { let _ = next_generation; }",
        ]:
            self.assertTrue(check_source(MINT_SITE, LEASE + extra), extra)
        for before, after in [
            ("pub(crate) fn commit", "pub fn commit"),
            ("fn next_generation(lease: &Lease)", "pub(crate) fn next_generation(lease: &Lease)"),
            ("-> Result<(), Error> {}", f"-> {TY} {{}}"),
            ("committed_lease_generation(next))", "other(next))"),
        ]:
            self.assertTrue(check_source(MINT_SITE, LEASE.replace(before, after)), after)

    def test_the_lease_file_cannot_stand_in_for_the_pinned_names(self):
        self.assertEqual(check_source(MINT_SITE, LEASE + "#[cfg(test)]\nmod tests;\n"), [])
        for extra in [
            f"use pos_core::{TY} as Generation;",
            f"use pos_core::{{{TY} as Generation, CoreError}};",
            f"use crate::{TY};",
            "use self::committed_lease_generation as mint;",
            "use self::next_generation as other;",
            "use self::commit_gateway_consent_lease_generation as other;",
            "mod child;",
            "mod tests;",
            "#[cfg(test)]\nmod tests {}",
            "fn key() {}",
        ]:
            self.assertTrue(check_source(MINT_SITE, LEASE + extra), extra)
        for body in ["fn inner() {}", "struct Inner;", "impl Inner for X {}", "use a::b;"]:
            for opening in ["    next_generation(lease)", "    store(lease)"]:
                inside = LEASE.replace(opening, body + "\n" + opening)
                self.assertTrue(check_source(MINT_SITE, inside), (body, opening))

    def test_the_pinned_functions_are_top_level_with_their_own_bodies(self):
        bodyless = LEASE.replace("Result<" + TY + ", Error> {\n    store", "Result<" + TY + ", Error>;\n    store")
        self.assertNotEqual(bodyless, LEASE)
        self.assertTrue(check_source(MINT_SITE, bodyless))
        start = LEASE.index("fn next_generation")
        end = LEASE.index("pub fn require_current")
        for opening in ["impl Store {", "trait Mint {", "mod tests {"]:
            nested = LEASE[:start] + opening + "\n" + LEASE[start:end] + "}\n" + LEASE[end:]
            self.assertTrue(check_source(MINT_SITE, nested), opening)
        for qualified in [
            f'pub extern "Rust" fn next_generation(',
            "pub extern fn next_generation(",
        ]:
            public = LEASE.replace("fn next_generation(", qualified)
            self.assertTrue(check_source(MINT_SITE, public), qualified)

    def test_precise_capturing_is_not_an_import(self):
        capturing = f"fn keys<'a>(x: &'a X) -> impl Iterator + use<'a> {{ x.keys() }}\n"
        self.assertEqual(check_source(MINT_SITE, LEASE + capturing), [])

    def test_the_permitted_sites_must_exist(self):
        for name in [CORE_SITE, MINT_SITE, LEAF_SOURCE]:
            with tempfile.TemporaryDirectory() as directory:
                root = tree(directory)
                (root / name).unlink()
                self.assertTrue(violations(root), name)
        self.assert_refused(MINT_SITE, "fn nothing() {}")
        self.assert_refused(CORE_SITE, "fn nothing() {}")

    def test_the_leaf_crate_is_pinned(self):
        for extra in [
            f"impl Default for {TY} {{ fn default() -> Self {{ todo() }} }}",
            f"impl From<NonZeroU64> for {TY} {{ fn from(v: NonZeroU64) -> Self {{ Self(v) }} }}",
            f"pub fn second(v: NonZeroU64) -> {TY} {{ {TY}(v) }}",
        ]:
            self.assert_refused(LEAF_SOURCE, LEAF_CODE + extra)
        derived = LEAF_CODE.replace("PartialOrd)]", "PartialOrd, serde::Deserialize)]")
        self.assert_refused(LEAF_SOURCE, derived)
        self.assert_refused(f"{HOME}/src/extra.rs", "")
        self.assert_refused(f"{HOME}/build.rs", "fn main() {}")
        manifest = MANIFESTS[f"{HOME}/Cargo.toml"]
        self.assert_refused(f"{HOME}/Cargo.toml", manifest + '[dependencies]\nserde = "1"\n')
        self.assert_refused(f"{HOME}/Cargo.toml", manifest + '[lib]\npath = "x.in"\n')

    def test_the_dependants_include_only_scanned_rust(self):
        lib = "crates/pos-store/src/lib.rs"
        for source in [
            'include!("generated.inc");',
            'include!(concat!(env!("OUT_DIR"), "/x.rs"));',
            '#[path = "other.txt"]\nmod other;',
            '#[cfg_attr(unix, path = "../../../target/x.rs")]\nmod other;',
        ]:
            self.assertTrue(check_source(lib, source), source)
            self.assertEqual(check_source("apps/x/src/main.rs", source), [], source)
        self.assertEqual(check_source(lib, 'include!("a/b.rs");\n#[path = "c.rs"]\nmod c;'), [])
        self.assertEqual(check_source(lib, 'const DOC: &str = "include!(x)";'), [])
        store = MANIFESTS["crates/pos-store/Cargo.toml"]
        for target in ["lib]", "[bin]]", "[test]]"]:
            text = store + f'[{target}\npath = "x.in"\n'
            self.assert_refused("crates/pos-store/Cargo.toml", text)
        self.assert_refused("crates/pos-core/build.rs", "fn main() {}")
        core = MANIFESTS["crates/pos-core/Cargo.toml"]
        self.assert_refused("crates/pos-core/Cargo.toml", '[package]\nbuild = "x.rs"\n' + core)

    def test_identifier_building_macros_are_refused_in_the_dependants(self):
        source = "paste::paste! { fn f() { [<committed_ lease_generation>](v); } }"
        self.assertTrue(check_source("crates/pos-store/src/lib.rs", source))
        joined = "concat_idents!(committed_, lease_generation)(v);"
        self.assertTrue(check_source("crates/pos-core/src/lib.rs", joined))
        self.assertEqual(check_source("apps/x/src/main.rs", source), [])
        store = MANIFESTS["crates/pos-store/Cargo.toml"]
        self.assert_refused("crates/pos-store/Cargo.toml", store + 'paste = "1"\n')
        for name in ["concat-idents", "concat_idents"]:
            self.assert_refused("crates/pos-store/Cargo.toml", store + f'{name} = "1"\n')
        with tempfile.TemporaryDirectory() as directory:
            root = tree(directory)
            shared = '[workspace.dependencies]\nglue = { package = "paste", version = "1" }\n'
            (root / "Cargo.toml").write_text(MANIFESTS["Cargo.toml"] + shared)
            self.assertEqual(violations(root), [])
            (root / "crates/pos-store/Cargo.toml").write_text(store + "glue = { workspace = true }\n")
            self.assertTrue(violations(root))

    def test_every_other_manifest_mention_is_refused(self):
        renamed = 'lease = { package = "pos-consent-lease-generation", path = "x" }\n'
        for text in [
            "[dependencies]\n" + OWN,
            "[dev-dependencies]\n" + renamed,
            "[dev_dependencies]\n" + OWN,
            "[build_dependencies]\n" + OWN,
            "[target.'cfg(unix)'.dev_dependencies]\n" + OWN,
            "[target.'cfg(unix)'.build_dependencies]\n" + renamed,
            '[features]\nx = ["pos-consent-lease-generation/test-support"]\n',
            '[patch.crates-io]\nx = { path = "../../crates/pos-consent-lease-generation" }\n',
        ]:
            self.assert_refused("apps/x/Cargo.toml", text)
            self.assert_refused("plugins/target/Cargo.toml", text)
        root = MANIFESTS["Cargo.toml"]
        self.assert_refused("Cargo.toml", root + "[workspace.dependencies]\n" + renamed)
        for text in [
            "[dependencies]\n" + renamed,
            "[dependencies]\n" + OWN + "[dev_dependencies]\n" + OWN,
            '[dependencies]\npos-consent-lease-generation = { path = "../pos-consent-lease-generation", features = ["test-support"] }\n',
        ]:
            self.assert_refused("crates/pos-store/Cargo.toml", text)

    def test_only_top_level_and_fuzz_build_trees_are_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = tree(directory)
            for name in ["target/x.rs", "fuzz/target/x.rs"]:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(IMPORT)
            self.assertEqual(violations(root), [])
        self.assert_refused("crates/x/src/target/hidden.rs", IMPORT)


if __name__ == "__main__":
    unittest.main()
