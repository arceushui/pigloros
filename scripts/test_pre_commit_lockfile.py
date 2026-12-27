#!/usr/bin/env python3
"""Test the lockfile check and Clippy settings of ``.githooks/pre-commit``.

Each case builds a temporary git repository with a workspace, a fuzz workspace
and a vendored directory source, so no network is used. ``cargo fmt``,
``cargo clippy`` and ``trunk`` are stubbed; the Clippy stub prints the
incremental setting it receives.

This test starts a real Cargo, so it runs in hosted CI only. Do not run it
where local Cargo is not allowed.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / ".githooks" / "pre-commit"
STALE_WORKSPACE = "pre-commit: Cargo.lock is stale"
STALE_FUZZ = "pre-commit: fuzz/Cargo.lock is stale"


def manifest(name: str, dependencies: str, extra: str = "") -> str:
    return (
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
        f"{extra}\n[dependencies]\n{dependencies}"
    )


APP_DEPENDENCIES = 'dep = "1"\nextra = "1"\nlocal = { path = "../local" }\n'
FUZZ_DEPENDENCIES = APP_DEPENDENCIES + 'app = { path = "../app" }\n'


class LockfileCheck(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.repo = base / "repo"
        stubs = base / "bin"
        self.scratch = base / "tmp"
        self.scratch.mkdir()
        real_cargo = shutil.which("cargo")
        self.assertIsNotNone(real_cargo, "this test needs cargo")
        self.write(
            stubs / "cargo",
            '#!/bin/sh\ncase "$1" in\nfmt) exit 0 ;;\n'
            'clippy) echo "clippy incremental=$CARGO_INCREMENTAL"; exit 0 ;;\nesac\n'
            f'exec "{real_cargo}" "$@"\n',
        )
        self.write(stubs / "trunk", "#!/bin/sh\nexit 0\n")
        for stub in stubs.iterdir():
            stub.chmod(0o755)

        self.environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        self.environment["PATH"] = f"{stubs}{os.pathsep}{os.environ['PATH']}"
        self.environment["CARGO_NET_OFFLINE"] = "true"
        self.environment["TMPDIR"] = str(self.scratch)
        self.environment["GIT_CONFIG_GLOBAL"] = os.devnull
        self.environment["GIT_CONFIG_NOSYSTEM"] = "1"

        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())
        self.write_repo(
            "rust-toolchain.toml",
            f'[toolchain]\nchannel = "{toolchain["toolchain"]["channel"]}"\n'
            'profile = "minimal"\n',
        )
        self.write_repo(
            ".cargo/config.toml",
            '[source.crates-io]\nreplace-with = "vendored"\n\n'
            '[source.vendored]\ndirectory = "vendor"\n',
        )
        for name in ("dep", "extra", "more"):
            self.release(name, "1.0.0")
        self.write_repo(
            "Cargo.toml",
            '[workspace]\nmembers = ["app"]\nexclude = ["local"]\nresolver = "2"\n',
        )
        self.write_repo("app/Cargo.toml", manifest("app", APP_DEPENDENCIES))
        self.write_repo("app/src/lib.rs", "")
        self.write_repo("local/Cargo.toml", manifest("local", ""))
        self.write_repo("local/src/lib.rs", "")
        self.write_repo(
            "fuzz/Cargo.toml", manifest("fuzz", FUZZ_DEPENDENCIES, "\n[workspace]\n")
        )
        self.write_repo("fuzz/src/lib.rs", "")
        self.cargo("generate-lockfile")
        self.cargo("generate-lockfile", directory="fuzz")
        self.git("init", "--quiet")
        self.git("add", "--all")
        self.git(
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--quiet",
            "--message=base",
        )

    @staticmethod
    def write(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def write_repo(self, relative: str, text: str) -> None:
        self.write(self.repo / relative, text)

    def release(self, name: str, version: str) -> None:
        crate = f"vendor/{name}-{version}"
        self.write_repo(
            f"{crate}/Cargo.toml",
            f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n',
        )
        self.write_repo(f"{crate}/src/lib.rs", "")
        self.write_repo(
            f"{crate}/.cargo-checksum.json",
            json.dumps({"files": {}, "package": "0" * 64}),
        )

    def run_in_repo(
        self, *command: str, directory: str = "."
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            command,
            cwd=self.repo / directory,
            env=self.environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def checked(self, *command: str, directory: str = ".") -> None:
        result = self.run_in_repo(*command, directory=directory)
        self.assertEqual(result.returncode, 0, result.stderr)

    def cargo(self, *arguments: str, directory: str = ".") -> None:
        self.checked("cargo", *arguments, directory=directory)

    def git(self, *arguments: str) -> None:
        self.checked("git", *arguments)

    def edit(self, relative: str, old: str, new: str) -> None:
        path = self.repo / relative
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1))

    def hook(self) -> subprocess.CompletedProcess[str]:
        """Stage every change, then run the hook."""
        self.git("add", "--all")
        return self.hook_on_index()

    def hook_on_index(self) -> subprocess.CompletedProcess[str]:
        result = self.run_in_repo("bash", str(HOOK))
        left = list(self.scratch.iterdir())
        self.assertEqual(left, [], "the hook left its temporary directory")
        return result

    def assert_rejected(
        self, message: str, result: subprocess.CompletedProcess[str] | None = None
    ) -> str:
        result = result or self.hook()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)
        return result.stderr

    def assert_refused_before_resolving(self, message: str) -> None:
        result = self.hook()
        self.assert_rejected(message, result)
        self.assertNotIn("verify staged", result.stdout)

    def test_correct_locks_pass_when_a_newer_release_exists(self) -> None:
        self.release("dep", "1.0.1")
        for relative in ("app/Cargo.toml", "fuzz/Cargo.toml"):
            self.edit(relative, "[package]", "# changed\n[package]")
        result = self.hook()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verify staged Cargo.lock ", result.stdout)
        self.assertIn("verify staged fuzz/Cargo.lock ", result.stdout)

    def assert_clippy_without_incremental_cache(self, first_call: str) -> None:
        for inherited in (None, "1"):
            with self.subTest(first_call=first_call, inherited=inherited):
                self.environment.pop("CARGO_INCREMENTAL", None)
                if inherited is not None:
                    self.environment["CARGO_INCREMENTAL"] = inherited
                result = self.hook()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(first_call, result.stdout)
                self.assertIn("  clippy: fuzz/Cargo.toml\n", result.stdout)
                settings = [
                    line
                    for line in result.stdout.splitlines()
                    if line.startswith("clippy incremental=")
                ]
                self.assertEqual(settings, ["clippy incremental=0"] * 2)

    def test_clippy_runs_without_the_incremental_cache(self) -> None:
        for relative in ("app/src/lib.rs", "fuzz/src/lib.rs"):
            self.write_repo(relative, "// changed\n")
        self.assert_clippy_without_incremental_cache("  clippy: app\n")
        self.edit("Cargo.toml", "[workspace]", "# changed\n[workspace]")
        self.assert_clippy_without_incremental_cache("  (workspace-level clippy)\n")

    def test_workspace_missing_entry_fails(self) -> None:
        self.edit("app/Cargo.toml", 'dep = "1"\n', 'dep = "1"\nmore = "1"\n')
        output = self.assert_rejected(STALE_WORKSPACE)
        self.assertIn("--- staged Cargo.lock", output)
        self.assertIn("+++ expected Cargo.lock", output)
        self.assertIn('+name = "more"', output)

    def test_workspace_leftover_registry_entry_fails(self) -> None:
        self.edit("app/Cargo.toml", 'extra = "1"\n', "")
        self.assert_rejected(STALE_WORKSPACE)

    def test_workspace_leftover_path_entry_fails(self) -> None:
        self.edit("app/Cargo.toml", 'local = { path = "../local" }\n', "")
        self.assert_rejected(STALE_WORKSPACE)

    def test_workspace_unsatisfied_requirement_fails(self) -> None:
        self.release("dep", "1.0.1")
        self.edit("app/Cargo.toml", 'dep = "1"', 'dep = "1.0.1"')
        self.assert_rejected(STALE_WORKSPACE)

    def test_fuzz_missing_entry_fails(self) -> None:
        self.edit("fuzz/Cargo.toml", 'dep = "1"\n', 'dep = "1"\nmore = "1"\n')
        output = self.assert_rejected(STALE_FUZZ)
        self.assertIn("+++ expected fuzz/Cargo.lock", output)
        self.assertIn('+name = "more"', output)

    def test_fuzz_leftover_registry_entry_fails(self) -> None:
        # `app` still needs `extra`, so drop both uses and keep the root lock right.
        self.edit("app/Cargo.toml", 'extra = "1"\n', "")
        self.edit("fuzz/Cargo.toml", 'extra = "1"\n', "")
        self.cargo("update", "--workspace")
        self.assert_rejected(STALE_FUZZ)

    def test_fuzz_leftover_path_entry_fails(self) -> None:
        self.edit("app/Cargo.toml", 'local = { path = "../local" }\n', "")
        self.edit("fuzz/Cargo.toml", 'local = { path = "../local" }\n', "")
        self.cargo("update", "--workspace")
        self.assert_rejected(STALE_FUZZ)

    def test_fuzz_unsatisfied_requirement_fails(self) -> None:
        self.release("dep", "1.0.1")
        self.edit("fuzz/Cargo.toml", 'dep = "1"', 'dep = "1.0.1"')
        self.assert_rejected(STALE_FUZZ)

    def test_member_change_that_stales_only_the_fuzz_lock_fails(self) -> None:
        self.edit("app/Cargo.toml", 'dep = "1"\n', 'dep = "1"\nmore = "1"\n')
        self.cargo("update", "--workspace")
        self.assert_rejected(STALE_FUZZ)

    def test_unresolvable_requirement_fails(self) -> None:
        self.edit("app/Cargo.toml", 'dep = "1"', 'dep = "2"')
        result = self.hook()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("failed to select a version", result.stderr)

    def test_stale_index_fails_when_the_working_tree_is_correct(self) -> None:
        original = (self.repo / "app/Cargo.toml").read_text()
        self.edit("app/Cargo.toml", 'dep = "1"\n', 'dep = "1"\nmore = "1"\n')
        self.git("add", "--all")
        self.write_repo("app/Cargo.toml", original)
        self.assert_rejected(STALE_WORKSPACE, self.hook_on_index())

    def test_correct_index_passes_when_the_working_tree_is_stale(self) -> None:
        self.edit("app/Cargo.toml", "[package]", "# changed\n[package]")
        self.git("add", "--all")
        self.edit("app/Cargo.toml", 'dep = "1"\n', 'dep = "1"\nmore = "1"\n')
        result = self.hook_on_index()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verify staged Cargo.lock ", result.stdout)

    def test_deleted_fuzz_manifest_with_a_kept_lock_fails(self) -> None:
        (self.repo / "fuzz/Cargo.toml").unlink()
        self.assert_refused_before_resolving(
            "deleting fuzz/Cargo.toml requires deleting fuzz/Cargo.lock"
        )

    def test_deleted_workspace_manifest_fails(self) -> None:
        (self.repo / "Cargo.toml").unlink()
        self.assert_refused_before_resolving(
            "deleting the workspace Cargo.toml is not supported"
        )

    def test_workspace_lock_removed_from_the_index_fails(self) -> None:
        self.edit("app/Cargo.toml", "[package]", "# changed\n[package]")
        self.git("add", "--all")
        self.git("rm", "--cached", "--quiet", "Cargo.lock")
        self.assert_rejected(STALE_WORKSPACE, self.hook_on_index())

    def test_fuzz_lock_removed_from_the_index_fails(self) -> None:
        self.edit("app/Cargo.toml", "[package]", "# changed\n[package]")
        self.git("add", "--all")
        self.git("rm", "--cached", "--quiet", "fuzz/Cargo.lock")
        self.assert_rejected(STALE_FUZZ, self.hook_on_index())


if __name__ == "__main__":
    unittest.main()
