#!/usr/bin/env python3
"""Tests for the derivation of test-only Rust sources for cargo-crap."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "cargo_crap_test_sources", ROOT / "scripts" / "cargo_crap_test_sources.py"
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load cargo_crap_test_sources.py")
SOURCES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCES)


class Workspace(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name).resolve()
        self.packages: list[dict] = []

    def write(self, path: str, text: str = "") -> pathlib.Path:
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
        return file

    def package(self, name: str, *targets: tuple[str, str], manifest: str = "") -> None:
        targets = targets or (("lib", "src/lib.rs"),)
        self.packages.append(
            {
                "manifest_path": str(self.write(f"{name}/Cargo.toml", manifest)),
                "targets": [
                    {"kind": [kind], "name": pathlib.Path(path).stem, "src_path": str(self.root / name / path)}
                    for kind, path in targets
                ],
            }
        )

    def metadata(self) -> dict:
        return {"workspace_root": str(self.root), "packages": self.packages}

    def derive(self) -> tuple[list[str], list[str]]:
        return SOURCES.test_only_sources(self.metadata())

    def crate(self, lib: str, *files: str, name: str = "a") -> None:
        self.package(name)
        self.write(f"{name}/src/lib.rs", lib)
        for file in files:
            self.write(f"{name}/{file}")


class ConditionTests(Workspace):
    def test_only_a_condition_that_requires_test_is_test_only(self) -> None:
        for condition, expected in (
            ("test", True),
            ('all(test, target_os = "linux")', True),
            ('all(unix, all(test, feature = "x"))', True),
            ("any(test, all(test, unix))", True),
            ('any(test, feature = "test-support")', False),
            ('all(unix, any(test, feature = "x"))', False),
            ("not(test)", False),
            ("any()", False),
            ('feature = "test"', False),
            ("unix", False),
        ):
            with self.subTest(condition=condition):
                self.packages.clear()
                self.crate(f"#[cfg({condition})]\nmod x;\n", "src/x.rs")
                self.assertEqual(self.derive()[0], ["a/src/x.rs"] if expected else [])

    def test_attributes_apply_only_to_the_item_they_precede(self) -> None:
        self.crate(
            "#[cfg(test)]\nuse std::fmt;\nmod production;\n"
            "#[cfg(test)]\n#[rustfmt::skip]\npub(crate) mod r#checked;\n"
            "struct S { #[cfg(test)] field: u8 }\nmod other;\n",
            "src/production.rs",
            "src/checked.rs",
            "src/other.rs",
        )
        self.assertEqual(self.derive(), (["a/src/checked.rs"], []))

    def test_name_lookalikes_without_the_attribute_stay_scored(self) -> None:
        self.crate(
            "mod tests;\nmod fixtures;\nmod test_support;\n",
            "src/tests.rs",
            "src/fixtures.rs",
            "src/test_support.rs",
        )
        self.assertEqual(self.derive(), ([], []))


class PathTests(Workspace):
    def test_files_below_a_test_module_are_test_only(self) -> None:
        self.package("a")
        self.write("a/src/lib.rs", "mod engine;\n")
        self.write("a/src/engine.rs", "#[cfg(test)]\nmod tests;\n")
        self.write("a/src/engine/tests.rs", "mod deeper;\nmod folder;\n")
        self.write("a/src/engine/tests/deeper.rs", '#[path = "beside.rs"]\nmod beside;\n')
        self.write("a/src/engine/tests/beside.rs")
        self.write("a/src/engine/tests/folder/mod.rs", "mod leaf;\n")
        self.write("a/src/engine/tests/folder/leaf.rs")
        self.assertEqual(
            self.derive(),
            (
                [
                    "a/src/engine/tests.rs",
                    "a/src/engine/tests/beside.rs",
                    "a/src/engine/tests/deeper.rs",
                    "a/src/engine/tests/folder/leaf.rs",
                    "a/src/engine/tests/folder/mod.rs",
                ],
                [],
            ),
        )

    def test_inline_modules_and_path_attributes_resolve_like_rustc(self) -> None:
        self.package("a")
        self.write("a/src/lib.rs", "mod engine;\n")
        self.write(
            "a/src/engine.rs",
            '#[cfg(test)]\nmod tests {\n    mod x;\n    #[path = "y_here.rs"]\n    mod y;\n}\n'
            '#[cfg(test)]\n#[path = "checks.rs"]\nmod checks;\n'
            '#[cfg(test)]\n#[path = "elsewhere"]\nmod moved { mod z; }\n'
            "mod live { mod w; }\n",
        )
        for file in (
            "a/src/engine/tests/x.rs",
            "a/src/engine/tests/y_here.rs",
            "a/src/checks.rs",
            "a/src/elsewhere/z.rs",
            "a/src/engine/live/w.rs",
        ):
            self.write(file)
        self.assertEqual(
            self.derive()[0],
            ["a/src/checks.rs", "a/src/elsewhere/z.rs", "a/src/engine/tests/x.rs", "a/src/engine/tests/y_here.rs"],
        )

    def test_a_file_that_production_also_reaches_stays_scored(self) -> None:
        self.package("a", ("lib", "src/lib.rs"), ("custom-build", "build.rs"))
        self.write(
            "a/src/lib.rs",
            "mod shared;\n#[cfg(test)]\n#[path = \"shared.rs\"]\nmod again;\n#[cfg(test)]\nmod aux;\n",
        )
        self.write("a/src/shared.rs")
        self.write("a/src/aux.rs")
        self.write("a/build.rs", '#[path = "src/aux.rs"]\nmod aux;\n')
        self.assertEqual(self.derive(), ([], []))

    def test_included_files_count_as_production_reach(self) -> None:
        self.crate(
            'include!("plain.rs");\ninclude!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/anchored.rs"));\n'
            'include!(concat!(env!("OUT_DIR"), "/generated.rs"));\n'
            '#[cfg(test)]\n#[path = "plain.rs"]\nmod one;\n'
            '#[cfg(test)]\n#[path = "anchored.rs"]\nmod two;\n'
            '#[cfg(test)]\nmod three { include!("only.rs"); }\n',
            "src/plain.rs",
            "src/anchored.rs",
            "src/only.rs",
        )
        self.assertEqual(self.derive(), (["a/src/only.rs"], []))

    def test_integration_tests_are_cfg_test_only_with_the_libtest_harness(self) -> None:
        self.package(
            "a",
            ("lib", "src/lib.rs"),
            ("test", "tests/harnessed.rs"),
            ("test", "tests/bare.rs"),
            manifest='[[test]]\nname = "bare"\nharness = false\n',
        )
        self.write("a/src/lib.rs")
        self.write("a/tests/harnessed.rs", '#[path = "../src/one.rs"]\nmod one;\n')
        self.write("a/tests/bare.rs", '#[path = "../src/two.rs"]\nmod two;\n')
        self.write("a/src/one.rs")
        self.write("a/src/two.rs")
        self.assertEqual(self.derive()[0], ["a/src/one.rs", "a/tests/harnessed.rs"])


class TextTests(Workspace):
    def test_mod_items_in_comments_and_strings_are_not_items(self) -> None:
        self.crate(
            "// #[cfg(test)] mod one;\n"
            "/* outer /* nested */ #[cfg(test)] mod two; */\n"
            'const A: &str = "#[cfg(test)] mod three; \\" }";\n'
            'const B: &str = r#"#[cfg(test)] mod four; " }"#;\n'
            "const C: [char; 3] = ['\"', '{', '\\''];\n"
            "const D: u8 = b'}';\n"
            "fn e<'a>(x: &'a str) -> &'a str { x }\n"
            "#[cfg(test)]\nmod real;\n",
            "src/one.rs",
            "src/two.rs",
            "src/three.rs",
            "src/four.rs",
            "src/real.rs",
        )
        listed, findings = self.derive()
        self.assertEqual(listed, ["a/src/real.rs"])
        self.assertEqual(
            findings,
            [f"a/src/{name}.rs: no target reaches it; it stays scored" for name in ("four", "one", "three", "two")],
        )

    def test_the_lexer_refuses_text_it_cannot_read(self) -> None:
        for source in ('"unterminated', "/* unterminated", "}", "{", "#[cfg(test)"):
            with self.subTest(source=source):
                self.packages.clear()
                self.crate(f"#[cfg(test)]\nmod x;\n{source}", "src/x.rs")
                listed, findings = self.derive()
                self.assertEqual(listed, [])
                self.assertTrue(findings[-1].startswith("::error file=a/src/lib.rs::"))


class MacroTests(Workspace):
    PROBE = '#[cfg(test)]\n#[path = "x.rs"]\nmod probe;\n'

    def listed_after(self, source: str, *files: str) -> list[str]:
        self.packages.clear()
        self.crate(source + "\n" + self.PROBE, "src/x.rs", *files)
        listed, findings = self.derive()
        self.assertEqual([finding for finding in findings if finding.startswith("::")], [])
        return listed

    def test_a_file_a_macro_may_declare_stays_scored(self) -> None:
        for source in (
            "quote!{ mod x; }",
            "quote!{ #[cfg(test)] mod x; }",
            "strip!{ #[cfg(test)] mod x; }",
            "macro_rules! never { () => { #[cfg(test)] mod x; } }",
            "m!(mod x;);",
            "cfg_if!{ if #[cfg(test)] { mod y; } else { mod x; } }",
            "decl!{ x }",
            "decl!(y, x);",
            'include!{"x.rs"}',
            'include!["x.rs"];',
            'fn f() { include!("x.rs",); }',
            'quote!{ include!("x.rs"); }',
            '#[cfg_attr(unix, path = "x.rs")]\nmod imp;',
            '#[path = "absent.rs"]\n#[path = "x.rs"]\nmod imp;',
        ):
            with self.subTest(source=source):
                self.assertEqual(self.listed_after(source), [])

    def test_valid_code_that_names_no_hidden_file_is_accepted(self) -> None:
        for source in (
            "quote!{ mod helpers; }",
            "macro_rules! m { () => { mod nothere; } }",
            "macro_rules! m { ($suite:ident) => { mod $suite { } } }",
            "macro_rules! m { (mod $name:ident;) => {} }",
            'include!(concat!(env!("OUT_DIR"), "/", "g.rs"));',
            'include!{concat!(env!("OUT_DIR"), "/g.rs"),}',
            "include!(env!(\"OUT_DIR\"));",
            "#[cfg(any())]\nmod nothing;",
            "assert!(a != b);",
            "#[cfg(test)]\nmod t { macro_rules! m { ($n:ident) => { mod $n; include!($n); } } }",
        ):
            with self.subTest(source=source):
                self.assertEqual(self.listed_after(source), ["a/src/x.rs"])

    def test_a_file_kept_only_by_a_bare_name_is_reported_with_the_macro(self) -> None:
        for source in ("vec![x];", "decl!(x);"):
            with self.subTest(source=source):
                self.packages.clear()
                self.crate(f"{source}\n#[cfg(test)]\nmod x;\n", "src/x.rs")
                self.write("a/src/x.rs", "mod y;\n")
                self.write("a/src/x/y.rs")
                self.assertEqual(
                    self.derive(),
                    (
                        [],
                        [f"a/src/{path}: stays scored: a macro in a/src/lib.rs is given its name" for path in ("x/y.rs", "x.rs")],
                    ),
                )

    def test_a_negated_expression_is_not_a_macro(self) -> None:
        for source in ("fn f(x: bool) { if !(x) {} }", "fn f(x: bool) -> bool { return !(x); }"):
            with self.subTest(source=source):
                self.assertEqual(self.listed_after(source), ["a/src/x.rs"])

    def test_a_macro_in_a_test_module_stays_test_only(self) -> None:
        self.crate("#[cfg(test)]\nmod t { quote!{ mod y; } decl!{ z } }\n", "src/t/y.rs", "src/t/z.rs")
        self.assertEqual(self.derive()[0], ["a/src/t/y.rs"])


class RefusalTests(Workspace):
    def test_escapes_and_attribute_variables_in_test_code_are_accepted(self) -> None:
        self.crate(
            '#[cfg(test)]\nmod t {\n    include!("\\x78.rs");\n    macro_rules! m { ($p:meta) => { #[$p] mod y; } }\n}\n'
            '#[path = r"x.rs"]\n#[cfg(test)]\nmod x;\n',
            "src/x.rs",
        )
        self.assertEqual(self.derive(), (["a/src/x.rs"], []))

    def test_a_form_that_could_hide_a_production_use_fails_and_says_what_to_change(self) -> None:
        for source, advice in (
            ("macro_rules! m { ($n:ident) => { mod $n; } }\nm!(x);", "literal mod item"),
            ("macro_rules! m { ($n:ident) => { #[cfg(test)] mod $n; } }", "literal mod item"),
            ('#[cfg_attr(unix, path = "u")]\nmod a { mod b; }', "two mods"),
            ("macro_rules! m { ($p:literal) => { #[path = $p] mod y; } }", "as a string literal without escapes"),
            ('#[path = "\\x78.rs"]\nmod y;', "without escapes"),
            ('#[path = "x\\\n    .rs"]\nmod y;', "without escapes"),
            ('#[cfg_attr(unix, path = "\\x78.rs")]\nmod y;', "without escapes"),
            ('include!("\\x78.rs");', "without escapes"),
            ("macro_rules! m { ($p:meta) => { #[$p] mod y; } }", "write the attribute out"),
            ("macro_rules! m { ($($p:meta)*) => { $(#[$p])* mod y; } }", "write the attribute out"),
            ("macro_rules! m { ($v:vis, $($p:meta)*) => { $(#[$p])* $v mod y; } }", "write the attribute out"),
            ("include!(env!(\"SOMEWHERE\"));", "string literal or under OUT_DIR"),
            ('include!(concat!(env!("HOME"), "/x.rs"));', "string literal or under OUT_DIR"),
            ("macro_rules! m { ($p:literal) => { include!($p); } }", "string literal or under OUT_DIR"),
        ):
            with self.subTest(source=source):
                self.packages.clear()
                self.crate(f"#[cfg(test)]\nmod x;\n{source}\n", "src/x.rs")
                listed, findings = self.derive()
                self.assertEqual(listed, [])
                self.assertTrue(findings[-1].startswith("::error file=a/src/lib.rs::cannot follow"))
                self.assertIn(advice, findings[-1])

    def test_the_same_path_in_two_packages_is_named_by_package(self) -> None:
        self.crate("#[cfg(test)]\nmod tests;\n", "src/tests.rs", name="a")
        self.crate("mod tests;\n", "src/tests.rs", name="b")
        self.assertEqual(self.derive(), (["a/src/tests.rs"], []))

    def test_a_path_that_would_also_match_another_file_stays_scored(self) -> None:
        self.crate("#[cfg(test)]\nmod tests;\n", "src/tests.rs", "vendor/a/src/tests.rs")
        listed, findings = self.derive()
        self.assertEqual(listed, [])
        self.assertIn("a/src/tests.rs: cannot be named unambiguously; it stays scored", findings)

    def test_a_path_with_glob_syntax_stays_scored(self) -> None:
        self.crate('#[cfg(test)]\n#[path = "t[1].rs"]\nmod x;\n', "src/t[1].rs")
        self.assertEqual(self.derive()[0], [])


class CommandTests(Workspace):
    def run_main(self, argv: list[str], stdin: str = "") -> tuple[int, str, str]:
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(stdin)):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status = SOURCES.main(argv)
        return status, output.getvalue(), errors.getvalue()

    def test_list_prints_derived_and_reviewed_sources_and_reports_findings(self) -> None:
        self.crate("#[cfg(test)]\nmod tests;\n", "src/tests.rs", "src/orphan.rs")
        status, output, errors = self.run_main(["list"], json.dumps(self.metadata()))
        self.assertEqual(status, 0)
        expected = sorted(["a/src/tests.rs", *SOURCES.REVIEWED_SOURCES])
        self.assertEqual(output.splitlines(), [f"--allow={path}" for path in expected])
        self.assertIn("a/src/orphan.rs: no target reaches it", errors)

    def test_list_fails_and_prints_no_source_when_one_cannot_be_followed(self) -> None:
        self.crate("#[cfg(test)]\nmod tests;\ninclude!(env!(\"X\"));\n", "src/tests.rs")
        status, output, errors = self.run_main(["list"], json.dumps(self.metadata()))
        self.assertEqual((status, output), (1, ""))
        self.assertIn("::error file=a/src/lib.rs::", errors)

    def test_drop_removes_exactly_the_listed_sources_from_a_report(self) -> None:
        kept = [
            "/w/crates/a/src/tests_production.rs",
            "/w/crates/b/src/tests.rs",
            "/w/othercrates/a/src/tests.rs",
        ]
        dropped = ["/w/crates/a/src/tests.rs", "crates/a/src/tests.rs", "C:\\w\\crates\\a\\src\\tests.rs"]
        report = self.write(
            "report.json",
            json.dumps({"version": "0.2.2", "entries": [{"file": file} for file in kept + dropped]}),
        )
        listed = self.write("list.txt", "--allow=crates/a/src/tests.rs\n")
        self.assertEqual(self.run_main(["drop", str(report), str(listed)])[0], 0)
        document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(document["version"], "0.2.2")
        self.assertEqual([entry["file"] for entry in document["entries"]], kept)
        report.write_text("not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            SOURCES.main(["drop", str(report), str(listed)])

    def test_unknown_arguments_are_refused(self) -> None:
        self.assertEqual(self.run_main(["lists"])[0], 2)


class ReviewedSourceTests(unittest.TestCase):
    def test_a_reviewed_source_is_added_only_here_and_with_a_reason(self) -> None:
        declarations = {
            "crates/pos-reference/src/provider_admission/test_support.rs": (
                "crates/pos-reference/src/provider_admission.rs",
                "test_support",
            ),
            "crates/pos-reference/src/selector/installation/fixture.rs": (
                "crates/pos-reference/src/selector/installation.rs",
                "fixture",
            ),
        }
        self.assertEqual(set(SOURCES.REVIEWED_SOURCES), set(declarations))
        for path, (parent, module) in declarations.items():
            with self.subTest(path=path):
                self.assertTrue(SOURCES.REVIEWED_SOURCES[path].strip())
                self.assertTrue((ROOT / path).is_file())
                source = (ROOT / parent).read_text(encoding="utf-8")
                lines = source[: source.index(f"pub mod {module};")].splitlines()
                attributes = []
                while lines and lines[-1].startswith("#["):
                    attributes.append(lines.pop())
                self.assertIn('#[cfg(any(test, feature = "test-support"))]', attributes)


if __name__ == "__main__":
    unittest.main()
