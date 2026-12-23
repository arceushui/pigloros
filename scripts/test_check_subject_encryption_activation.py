#!/usr/bin/env python3
"""Adversarial E15 fixtures, with no Cargo execution."""

import tempfile
import unittest
from unittest import mock
from pathlib import Path

from check_subject_encryption_activation import check_source, violations

GATE = '#![cfg(any(test, feature = "test-support"))]\n'
LOCK = "pub struct SubjectEncryptorLock; impl SubjectEncryptorLock { fn acquire() {} }"
OWNER = "impl EnrollmentPort for RealOwner {} impl UnlockPort for RealOwner {}"


class ActivationPolicyTests(unittest.TestCase):
    def test_activation_definitions_require_a_real_leading_gate(self):
        for surface in [LOCK, OWNER, "fn build() -> Result<SubjectEncryptorLock, Error> {}"]:
            self.assertEqual(check_source("crates/x/src/fixture.rs", GATE + surface), [])
            for prefix in ["", "// " + GATE, 'const DOC: &str = r#"' + GATE + '"#;\n', "fn prior() {}\n" + GATE, '#[cfg(any(test, feature = "test-support"))]\n', '#![allow(dead_code)]\n' + GATE, '#![cfg(target_os = "linux")]\n' + GATE]:
                self.assertTrue(check_source("crates/x/src/fixture.rs", prefix + surface))

    def test_adr_137_constructors_require_the_gate(self):
        # ADR-137 G2: each constructor is confined to gated files; its type is not.
        # The lease constructor, the root guard and the permit minter.
        for name in [
            "OwnerStoreRootGuardV1",
            "register_owner_process_key",
            "acquire_gateway_consent_lease",
            "mint_owner_consent_permit",
            "destroy_subject_key",
            "VolatileSubjectNonceLedgerV1",
            "OwnerEnrollmentAdapter",
            "OwnerUnlockAdapter",
            "VolatileEnrollmentStore",
        ]:
            for source in [
                f"fn build() {{ owner::{name}(); }}",
                f"fn build() {{ let f = owner::{name}; }}",
                f"use owner::{name};",
            ]:
                self.assertTrue(check_source("crates/x/src/lib.rs", source), source)
                self.assertEqual(check_source("crates/x/src/fixture.rs", GATE + source), [], source)
                self.assertTrue(check_source("apps/x/src/main.rs", GATE + source), source)
            for source in [f"use owner::{name} as Hidden;", f"use owner::r#{name};"]:
                self.assertTrue(check_source("crates/x/src/fixture.rs", GATE + source), source)
        # Word boundaries keep longer identifiers that merely contain a name clean.
        for name in ["destroy_subject_key_v2", "my_destroy_subject_key", "xVolatileSubjectNonceLedgerV1"]:
            self.assertEqual(check_source("crates/x/src/lib.rs", f"fn build() {{ {name}(); }}"), [], name)
        for name in ["GatewayConsentLeaseV1", "OwnerConsentPermitV1", "ConsentLeaseGenerationV1"]:
            self.assertEqual(check_source("crates/x/src/lib.rs", f"fn bind(_: {name}) {{}}"), [], name)

    def test_aliases_and_raw_names_do_not_hide_the_surface(self):
        for name in ["SubjectEncryptorLock", "EnrollmentPort", "UnlockPort"]:
            for source in [f"use owner::{name} as Hidden;", f"use owner::{{{name} as Hidden}};", f"use owner::r#{name};", f"type Hidden = owner::{name};"]:
                self.assertTrue(check_source("crates/x/src/lib.rs", GATE + source))

    def test_indirect_construction_and_arbitrary_nonfake_self_types(self):
        sources = [
            "fn build(path: &Path) -> impl Debug { let f = SubjectEncryptorLock::acquire; f(path) }",
            "fn build(fd: OwnedFd) -> impl Debug { SubjectEncryptorLock { _file: fd } }",
            "fn build() { let f = <SubjectEncryptorLock as Factory>::build; }",
        ]
        for owner in ["&RealOwner", "(RealOwner,)", "Box<RealOwner>", "RealOwner"]:
            for port in ["EnrollmentPort", "UnlockPort"]:
                sources.append(f"impl {port} for {owner} {{}}")
        sources.append("impl<T> EnrollmentPort for T where T: RealMarker {}")
        sources.append("impl<T: Trait<{ 1 }>> EnrollmentPort for Owner<T> {}")
        sources.append("impl<T: Trait<{ 1 }>> owner::UnlockPort for Owner<T> {}")
        sources.append("impl EnrollmentPort for [RealOwner; { 1 }] {}")
        sources.append("impl UnlockPort for for<'a> fn(&'a RealOwner) {}")
        sources.extend([
            "impl EnrollmentPort<> for RealOwner {}",
            "impl UnlockPort::<> for RealOwner {}",
            "impl EnrollmentPort<>for&RealOwner {}",
            "impl UnlockPort::<>for(RealOwner,) {}",
            "impl EnrollmentPort for[RealOwner; 1] {}",
            "impl UnlockPort for&RealOwner {}",
            "impl EnrollmentPort for::owner::RealOwner {}",
        ])
        sources.append("impl owner::UnlockPort for owner::RealOwner {}")
        sources.append("macro_rules! install { ($port:path) => { impl $port for RealOwner {} } } install!(EnrollmentPort);")
        sources.append("install!((owner::UnlockPort, RealOwner));")
        for source in sources:
            self.assertTrue(check_source("crates/x/src/lib.rs", source), source)
            self.assertEqual(check_source("crates/x/src/fixture.rs", GATE + source), [], source)

    def test_apps_allow_only_explicit_test_items(self):
        call = "fn exercise() { SubjectEncryptorLock::acquire(); }"
        for source in [call, GATE + call, "#[cfg(test)] mod tests {}\n" + call]:
            self.assertTrue(check_source("apps/x/src/main.rs", source))
        for source in ["#[cfg(test)] " + call, "#[cfg(test)] mod tests { " + call + " }", "#![cfg(test)]\n" + GATE + call]:
            # The constructor call itself also belongs in a gated fixture file.
            self.assertEqual(check_source("apps/x/src/test.rs", GATE + source), [])
        self.assertEqual(check_source("apps/x/src/test.rs", GATE + "#[cfg(test)] use owner::SubjectEncryptorLock;"), [])

    def test_the_leased_open_is_allowed_in_one_gateway_file_only(self):
        gate = '#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]\n'
        call = "fn open() { open_leased_owner_store_v1(dir, main, context); }"
        allowed = "apps/piglor-gateway/src/profile_serve.rs"
        allowance = {allowed: "open_leased_owner_store_v1"}
        self.assertEqual(check_source(allowed, gate + call, (), allowance), [])
        self.assertTrue(check_source(allowed, call, (), allowance))
        self.assertTrue(check_source(allowed, call))
        for other in ["apps/piglor-gateway/src/main.rs", "apps/piglor-gateway/src/profile_serve/other.rs", "crates/x/src/lib.rs"]:
            self.assertTrue(check_source(other, gate + call, (), allowance), other)
        self.assertEqual(check_source("crates/x/src/lib.rs", GATE + call, (), allowance), [])
        for extra in [" fn g() { SubjectEncryptorLock::acquire(); }", " fn g() { OwnerStoreRootGuardV1::lock_leased(); }"]:
            self.assertTrue(check_source(allowed, gate + call + extra, (), allowance))
        for alias in ["use pos_store::open_leased_owner_store_v1 as open;", "type Open = fn() -> open_leased_owner_store_v1;"]:
            self.assertTrue(check_source(allowed, gate + alias, (), allowance), alias)

    def test_each_app_allowance_entry_names_exactly_its_own_constructor(self):
        import check_subject_encryption_activation as checker

        gate = '#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]\n'
        leased = "fn f() { open_leased_owner_store_v1(); }"
        guard = "fn f() { OwnerStoreRootGuardV1::lock_lease_free(); }"
        serve = "apps/piglor-gateway/src/profile_serve.rs"
        migration = "apps/piglor-gateway/src/owner_mode_migration.rs"
        self.assertEqual(sorted(checker.APP_ALLOWANCE), sorted([serve, migration]))
        for path, own, foreign in [(serve, leased, guard), (migration, guard, leased)]:
            self.assertEqual(check_source(path, gate + own, (), checker.APP_ALLOWANCE), [])
            self.assertTrue(check_source(path, own, (), checker.APP_ALLOWANCE), path)
            self.assertTrue(check_source(path, gate + foreign, (), checker.APP_ALLOWANCE), path)

    def test_the_app_allowance_entries_must_be_live_and_gated(self):
        gate = '#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "apps/x").mkdir(parents=True)
            (root / "apps/x/gated.rs").write_text(gate + "fn f() {}")
            (root / "apps/x/ungated.rs").write_text("fn f() {}")
            self.assertEqual(violations(root, (), {"apps/x/gated.rs": "OwnerStoreRootGuardV1"}), [])
            self.assertTrue(any("does not exist" in e for e in violations(root, (), {"apps/x/gone.rs": "OwnerStoreRootGuardV1"})))
            self.assertTrue(any("lacks its file gate" in e for e in violations(root, (), {"apps/x/ungated.rs": "OwnerStoreRootGuardV1"})))

    def test_the_app_allowance_takes_only_activation_constructors_under_apps(self):
        gate = '#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "apps/x").mkdir(parents=True)
            (root / "apps/x/gated.rs").write_text(gate + "fn f() {}")
            (root / "lib.rs").write_text(gate + "fn f() {}")
            for name in ["EnrollmentPort", "OwnerStoreRootGuard", ".*"]:
                found = violations(root, (), {"apps/x/gated.rs": name})
                self.assertTrue(any("no activation constructor" in e for e in found), name)
            found = violations(root, (), {"lib.rs": "OwnerStoreRootGuardV1"})
            self.assertTrue(any("outside apps/" in e for e in found))

    def test_comments_literals_and_real_protocol_fakes(self):
        for text in ["// " + LOCK, "/* outer /* nested */ " + OWNER + " */", 'const TEXT: &str = r#"' + LOCK + '"#;', "fn validation(_: TargetOs) {}"]:
            self.assertEqual(check_source("apps/x/src/main.rs", text), [])
        path = "crates/pos-owner-bridge/tests/protocol/main.rs"
        self.assertEqual(check_source(path, "impl EnrollmentPort for FakeEnrollment {} impl UnlockPort for FakeUnlock {}"), [])
        self.assertTrue(check_source("crates/x/src/fake.rs", "impl EnrollmentPort for FakeEnrollment {}"))
        self.assertTrue(check_source(path, "impl EnrollmentPort for PretendFake {}"))

    def test_filesystem_scan_keeps_nested_target_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ["target/generated.rs", "crates/x/src/target/hidden.rs"]:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(LOCK)
            found = violations(root)
            self.assertEqual(len(found), 1)
            self.assertIn("crates/x/src/target/hidden.rs", found[0])

    def test_production_allowlist(self):
        call = "fn build() { SubjectEncryptorLock::acquire(); }"
        path = "crates/x/src/real.rs"
        self.assertEqual(check_source(path, call, ()), check_source(path, call))
        self.assertTrue(check_source(path, call, ()))
        self.assertEqual(check_source(path, call, (path,)), [])
        self.assertEqual(check_source(path, OWNER, (path,)), [])
        self.assertTrue(check_source("crates/x/src/other.rs", call, (path,)))
        self.assertTrue(check_source(path, "use owner::SubjectEncryptorLock as Hidden;", (path,)))
        owner_app = "apps/piglor-owner/src/main.rs"
        self.assertTrue(check_source(owner_app, call, ()))
        self.assertEqual(check_source(owner_app, call, (owner_app,)), [])
        other_app = "apps/x/src/main.rs"
        self.assertTrue(check_source(other_app, call, (other_app,)))

    def test_allowlist_entries_must_be_live_and_ungated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, text in {"real.rs": LOCK, "gated.rs": GATE + LOCK}.items():
                (root / name).write_text(text)
            self.assertEqual(violations(root, ("real.rs",)), [])
            self.assertTrue(any("does not exist" in e for e in violations(root, ("gone.rs", "real.rs"))))
            stale = violations(root, ("gated.rs",))
            self.assertTrue(any("also gated" in e for e in stale))
            (root / "apps/piglor-owner/src").mkdir(parents=True)
            (root / "apps/piglor-owner/src/main.rs").write_text(LOCK)
            self.assertEqual(violations(root, ("real.rs", "apps/piglor-owner/src/main.rs")), [])
            (root / "apps/piglor-owner-evil").mkdir()
            (root / "apps/piglor-owner-evil/main.rs").write_text("fn main() {}")
            self.assertTrue(any("outside" in e for e in violations(root, ("apps/piglor-owner-evil/main.rs",))))
            (root / "notes.txt").write_text("x")
            (root / "target").mkdir()
            (root / "target/gen.rs").write_text("fn f() {}")
            for entry in ["notes.txt", "crates/../real.rs", "./real.rs", "target/gen.rs", str(root / "real.rs")]:
                found = violations(root, (entry,))
                self.assertTrue(any("scan visits" in e for e in found), entry)
            (root / "apps/x").mkdir(parents=True)
            (root / "apps/x/main.rs").write_text("fn main() {}")
            self.assertTrue(any("outside" in e for e in violations(root, ("apps/x/main.rs",))))

    def test_prefilter_skips_only_files_without_a_guarded_name(self):
        # scan and strip_comments only blank text, so a file whose raw bytes name no
        # activation type or owner port cannot match after scanning: it is skipped.
        import check_subject_encryption_activation as checker

        scanned = []
        original = checker.scan

        def recording(text):
            scanned.append(text)
            return original(text)

        with mock.patch.object(checker, "scan", recording):
            self.assertEqual(check_source("crates/x/src/plain.rs", "// plain\nfn f() {}\n"), [])
            self.assertEqual(scanned, [])
            self.assertTrue(check_source("crates/x/src/lib.rs", OWNER))
            self.assertEqual(scanned, [OWNER])


if __name__ == "__main__":
    unittest.main()
