#!/usr/bin/env python3
"""The image mirror copies only verified digests and only its workflow publishes."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

import mirror_pinned_images as mirror

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/mirror_pinned_images.py"
WORKFLOW = ROOT / ".github/workflows/mirror-images.yml"
MANIFEST = b'{"schemaVersion": 2}'
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
OTHER = b'{"schemaVersion": 2, "other": true}'
ROW = f"ubuntu mirror.gcr.io/library/ubuntu 24.04 {DIGEST}\n"
SOURCE = f"mirror.gcr.io/library/ubuntu@{DIGEST}"
COPY = f"ghcr.io/arceushui/pigloros/base/ubuntu:24.04-{DIGEST[7:19]}"

# A registry: each reference is a file holding its manifest, and `create`
# copies the file named by the source to the one named by the tag.
FAKE_DOCKER = """#!{python}
import pathlib, sys
registry = pathlib.Path({registry!r})
def stored(reference):
    return registry / reference.replace("/", "_")
arguments = sys.argv[1:]
with (registry / "calls").open("a") as calls:
    calls.write(" ".join(arguments[2:]) + "\\n")
if arguments[2] == "inspect":
    manifest = stored(arguments[4])
    if not manifest.exists():
        sys.exit("ERROR: not found")
    sys.stdout.buffer.write(manifest.read_bytes())
else:
    if (registry / "refuse").exists():
        sys.exit("toomanyrequests: Rate exceeded")
    content = stored(arguments[5]).read_bytes()
    if (registry / "rewrite").exists():
        content += b" "
    stored(arguments[4]).write_bytes(content)
"""


class Mirror(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.registry = Path(directory.name)
        docker = self.registry / "docker"
        docker.write_text(
            FAKE_DOCKER.format(python=sys.executable, registry=str(self.registry)),
            encoding="utf-8",
        )
        docker.chmod(0o755)

    def put(self, reference: str, content: bytes) -> None:
        (self.registry / reference.replace("/", "_")).write_bytes(content)

    def run_mirror(self, rows: str = ROW) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        images = self.registry / "images.txt"
        images.write_text(rows, encoding="utf-8")
        (self.registry / "calls").write_text("", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(images)],
            check=False,
            capture_output=True,
            text=True,
            env={"PATH": f"{self.registry}:{os.environ['PATH']}"},
        )
        return result, (self.registry / "calls").read_text(encoding="utf-8").splitlines()

    def test_a_missing_copy_is_verified_copied_and_verified_again(self) -> None:
        self.put(SOURCE, MANIFEST)
        result, calls = self.run_mirror()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            calls,
            [
                f"inspect --raw {COPY}",
                f"inspect --raw {SOURCE}",
                f"create --tag {COPY} {SOURCE}",
                f"inspect --raw {COPY}",
            ],
        )

    def test_an_existing_copy_is_left_alone(self) -> None:
        self.put(COPY, MANIFEST)
        result, calls = self.run_mirror()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [f"inspect --raw {COPY}"])

    def test_a_source_with_another_digest_is_never_pushed(self) -> None:
        self.put(SOURCE, OTHER)
        result, calls = self.run_mirror()
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"{SOURCE} is not {DIGEST}", result.stderr)
        self.assertFalse(any(call.startswith("create") for call in calls))

    def test_a_missing_source_fails(self) -> None:
        result, calls = self.run_mirror()
        self.assertEqual(result.returncode, 1)
        self.assertIn("not found", result.stderr)
        self.assertEqual(len(calls), 2)

    def test_a_refused_copy_fails_once_with_the_reason(self) -> None:
        self.put(SOURCE, MANIFEST)
        (self.registry / "refuse").touch()
        result, calls = self.run_mirror()
        self.assertEqual(result.returncode, 1)
        self.assertIn("toomanyrequests: Rate exceeded", result.stderr)
        self.assertEqual(sum(call.startswith("create") for call in calls), 1)

    def test_a_copy_with_another_digest_fails(self) -> None:
        self.put(SOURCE, MANIFEST)
        (self.registry / "rewrite").touch()
        result, _ = self.run_mirror()
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"{COPY} is not {DIGEST}", result.stderr)


class Policy(unittest.TestCase):
    def test_the_committed_list_is_usable(self) -> None:
        self.assertTrue(mirror.read_list(mirror.LIST))
        self.assertEqual(mirror.DESTINATION, "ghcr.io/arceushui/pigloros/base")

    def test_unusable_lists_are_refused(self) -> None:
        for name, rows in {
            "empty": "# nothing\n",
            "no digest": "ubuntu mirror.gcr.io/library/ubuntu 24.04\n",
            "short digest": "ubuntu mirror.gcr.io/library/ubuntu 24.04 sha256:abc\n",
            "Docker Hub": f"ubuntu docker.io/library/ubuntu 24.04 {DIGEST}\n",
            "bare Docker Hub name": f"ubuntu library/ubuntu 24.04 {DIGEST}\n",
            "source with a digest": f"ubuntu {SOURCE} 24.04 {DIGEST}\n",
            "name outside the prefix": f"../piglor mirror.gcr.io/library/ubuntu 24.04 {DIGEST}\n",
            "name twice": ROW + ROW,
        }.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                images = Path(directory) / "images.txt"
                images.write_text(rows, encoding="utf-8")
                with self.assertRaises(mirror.MirrorError):
                    mirror.read_list(images)

    def test_the_workflow_publishes_only_from_main_or_by_hand(self) -> None:
        workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        self.assertEqual(
            workflow["on"],
            {
                "push": {
                    "branches": ["main"],
                    "paths": [
                        ".github/pinned-images.txt",
                        ".github/workflows/mirror-images.yml",
                        "scripts/mirror_pinned_images.py",
                    ],
                },
                "workflow_dispatch": "",
            },
        )
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(list(workflow["jobs"]), ["mirror"])
        job = workflow["jobs"]["mirror"]
        self.assertEqual(job["permissions"], {"contents": "read", "packages": "write"})
        self.assertEqual(
            [step.get("uses", step.get("run")) for step in job["steps"]],
            [
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550",
                "python3 scripts/mirror_pinned_images.py",
            ],
        )

    def test_no_pull_request_workflow_runs_the_mirror(self) -> None:
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            text = path.read_text(encoding="utf-8")
            if path != WORKFLOW:
                self.assertNotIn("python3 scripts/mirror_pinned_images.py", text, path.name)


if __name__ == "__main__":
    unittest.main()
