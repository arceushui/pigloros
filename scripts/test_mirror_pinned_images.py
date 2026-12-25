#!/usr/bin/env python3
"""The image mirror copies only verified digests and only its workflow publishes."""

from __future__ import annotations

import hashlib
import json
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
CHILD = b'{"schemaVersion": 2, "layers": []}'
OTHER = b'{"schemaVersion": 2, "other": true}'


def digest_of(manifest: bytes) -> str:
    return "sha256:" + hashlib.sha256(manifest).hexdigest()


CHILD_DIGEST = digest_of(CHILD)
ATTESTATION = b'{"schemaVersion": 2, "layers": [], "subject": {}}'
ATTESTATION_DIGEST = digest_of(ATTESTATION)
CHILDREN = ((CHILD_DIGEST, CHILD), (ATTESTATION_DIGEST, ATTESTATION))
MANIFEST = json.dumps(
    {
        "manifests": [
            {"digest": CHILD_DIGEST, "platform": {"architecture": "amd64", "os": "linux"}},
            {
                "digest": ATTESTATION_DIGEST,
                "platform": {"architecture": "unknown", "os": "unknown"},
            },
        ]
    }
).encode()
DIGEST = digest_of(MANIFEST)
APPROVED = tuple(
    mirror.Image(name, source_repository, tag, "sha256:" + digest)
    for name, source_repository, tag, digest in (
        ("ubuntu", "mirror.gcr.io/library/ubuntu", "24.04",
         "224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254"),
        ("rust", "mirror.gcr.io/library/rust", "1.97.1-slim-bookworm",
         "99e09cb2284e2ddbb73a995deee3e91783fd04d177602ccf6eab326d778ee777"),
        ("debian", "mirror.gcr.io/library/debian", "12-slim",
         "7b140f374b289a7c2befc338f42ebe6441b7ea838a042bbd5acbfca6ec875818"),
        ("buildkit", "mirror.gcr.io/moby/buildkit", "v0.35.2",
         "806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"),
    )
)
REVIEWED_WORKFLOW = {
    "name": "mirror images",
    "on": {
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
    "permissions": {},
    "env": {"RUSTUP_AUTO_INSTALL": "0"},
    "concurrency": {
        "group": "mirror-images-${{ github.ref }}",
        "cancel-in-progress": "false",
    },
    "jobs": {
        "mirror": {
            "name": "mirror",
            "if": "github.ref == 'refs/heads/main'",
            "runs-on": "ubuntu-24.04",
            "timeout-minutes": "30",
            "permissions": {"contents": "read", "packages": "write"},
            "steps": [
                {
                    "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                    "with": {"persist-credentials": "false"},
                },
                {
                    "name": "Log in to GitHub Container Registry",
                    "uses": "docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550",
                    "with": {
                        "registry": "ghcr.io",
                        "username": "${{ github.actor }}",
                        "password": "${{ secrets.GITHUB_TOKEN }}",
                    },
                },
                {
                    "name": "Copy the listed images",
                    "run": "python3 scripts/mirror_pinned_images.py",
                },
            ],
        }
    },
}


# A registry: each reference is a file holding its manifest, and `create`
# copies the file named by the source, and its children, to the tag's
# repository. A file named `private` hides the copies from a login-less read.
FAKE_DOCKER = """#!{python}
import hashlib, json, os, pathlib, sys
registry = pathlib.Path({registry!r})
def stored(reference):
    return registry / reference.replace("/", "_")
def repository(reference):
    return reference.split("@")[0] if "@" in reference else reference.rsplit(":", 1)[0]
arguments = sys.argv[1:]
def limit(reference):
    remaining = stored("limit " + reference)
    if remaining.exists() and int(remaining.read_text()):
        remaining.write_text(str(int(remaining.read_text()) - 1))
        sys.exit(
            "#1 ERROR: copy: unexpected status from GET request to a: 403 Forbidden\\n"
            "ERROR: copy: failed to copy: httpReadSeeker: failed open: unexpected "
            "status from GET request to https://mirror.gcr.io/v2/a/blobs/b: "
            "429 Too Many Requests\\ntoomanyrequests: Quota exceeded"
        )
anonymous = (
    "DOCKER_CONFIG" in os.environ
    and not os.listdir(os.environ["DOCKER_CONFIG"])
    and "DOCKER_AUTH_CONFIG" not in os.environ
)
with (registry / "calls").open("a") as calls:
    calls.write(("anonymous " if anonymous else "") + " ".join(arguments[2:]) + "\\n")
if arguments[2] == "inspect":
    reference = arguments[4]
    limit(reference)
    if (registry / "broken").exists():
        sys.exit("ERROR: unexpected status: 403 Forbidden")
    if anonymous and (registry / "private").exists():
        sys.exit("ERROR: 401 Unauthorized")
    manifest = stored(reference)
    if "@" in reference and not manifest.exists():
        # A pushed manifest is also found by its digest.
        digest = reference.split("@")[1]
        for other in registry.glob(repository(reference).replace("/", "_") + ":*"):
            if "sha256:" + hashlib.sha256(other.read_bytes()).hexdigest() == digest:
                manifest = other
    if not manifest.exists():
        sys.exit("ERROR: " + reference + ": not found")
    sys.stdout.buffer.write(manifest.read_bytes())
else:
    tag, source = arguments[4], arguments[5]
    limit(source + " create")
    if (registry / "refuse").exists():
        sys.exit("toomanyrequests: Rate exceeded")
    content = stored(source).read_bytes()
    for child in json.loads(content).get("manifests", []):
        held = stored(repository(source) + "@" + child["digest"])
        if held.exists() and not (registry / "drop-children").exists():
            stored(repository(tag) + "@" + child["digest"]).write_bytes(held.read_bytes())
    if (registry / "rewrite").exists():
        content += b" "
    stored(tag).write_bytes(content)
"""
# Runs the script with its waits recorded instead of slept.
RUNNER = """
import pathlib, runpy, sys, time
waits, script = pathlib.Path(sys.argv[1]), sys.argv[2]
def record(seconds):
    with waits.open("a") as log:
        log.write(str(seconds) + "\\n")
time.sleep = record
sys.argv = sys.argv[2:]
runpy.run_path(script, run_name="__main__")
"""


def row(name: str, manifest: bytes = MANIFEST) -> str:
    return f"{name} mirror.gcr.io/library/{name} 1 {digest_of(manifest)}\n"


def source(name: str, digest: str = DIGEST) -> str:
    return f"mirror.gcr.io/library/{name}@{digest}"


def copy(name: str, digest: str = DIGEST) -> str:
    return f"ghcr.io/arceushui/pigloros/base/{name}:1-{digest[7:19]}"


def held(name: str, digest: str) -> str:
    return f"ghcr.io/arceushui/pigloros/base/{name}@{digest}"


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

    def put_image(self, name: str) -> None:
        self.put(source(name), MANIFEST)
        for digest, child in CHILDREN:
            self.put(source(name, digest), child)

    def put_copy(self, name: str) -> None:
        self.put(copy(name), MANIFEST)
        for digest, child in CHILDREN:
            self.put(held(name, digest), child)

    def run_mirror(
        self, rows: str = row("ubuntu")
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        images = self.registry / "images.txt"
        images.write_text(rows, encoding="utf-8")
        (self.registry / "calls").write_text("", encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                RUNNER,
                str(self.registry / "waits"),
                str(SCRIPT),
                str(images),
            ],
            check=False,
            capture_output=True,
            text=True,
            env={
                "PATH": f"{self.registry}:{os.environ['PATH']}",
                # Credentials Docker would read beside its configuration.
                "DOCKER_AUTH_CONFIG": '{"auths": {"ghcr.io": {"auth": "eDp5"}}}',
            },
        )
        return result, (self.registry / "calls").read_text(encoding="utf-8").splitlines()

    def limit(self, reference: str, times: int) -> None:
        self.put(f"limit {reference}", str(times).encode())

    def waits(self) -> list[int]:
        log = self.registry / "waits"
        return [int(line) for line in log.read_text().split()] if log.exists() else []

    def assert_fails(self, message: str, rows: str = row("ubuntu")) -> list[str]:
        result, calls = self.run_mirror(rows)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        return calls

    def test_every_listed_image_is_copied_verified_and_read_without_a_login(self) -> None:
        names = ("ubuntu", "rust", "debian")
        for name in names:
            self.put_image(name)
        result, calls = self.run_mirror("".join(map(row, names)))
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = []
        for name in names:
            expected += [
                f"inspect --raw {copy(name)}",
                f"inspect --raw {source(name)}",
                f"create --tag {copy(name)} {source(name)}",
                f"inspect --raw {copy(name)}",
                *(f"inspect --raw {held(name, digest)}" for digest, _ in CHILDREN),
                f"anonymous inspect --raw {held(name, DIGEST)}",
            ]
        self.assertEqual(calls, expected)

    def test_an_existing_copy_is_left_alone(self) -> None:
        self.put_copy("ubuntu")
        result, calls = self.run_mirror()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(call.startswith("create") for call in calls))

    def test_a_tag_on_another_digest_is_never_overwritten(self) -> None:
        self.put_image("ubuntu")
        self.put(copy("ubuntu"), OTHER)
        calls = self.assert_fails(f"is {digest_of(OTHER)}, not the listed {DIGEST}")
        self.assertEqual(calls, [f"inspect --raw {copy('ubuntu')}"])

    def test_an_unreadable_registry_creates_nothing(self) -> None:
        self.put_image("ubuntu")
        (self.registry / "broken").touch()
        calls = self.assert_fails("cannot tell whether")
        self.assertEqual(calls, [f"inspect --raw {copy('ubuntu')}"])

    def test_an_existing_copy_without_any_one_child_fails(self) -> None:
        for digest, _ in CHILDREN:
            with self.subTest(digest=digest):
                self.put_copy("ubuntu")
                (self.registry / held("ubuntu", digest).replace("/", "_")).unlink()
                self.assert_fails(f"cannot read {held('ubuntu', digest)}")

    def test_a_child_with_other_content_fails(self) -> None:
        for digest, _ in CHILDREN:
            with self.subTest(digest=digest):
                self.put_copy("ubuntu")
                self.put(held("ubuntu", digest), OTHER)
                self.assert_fails(
                    f"{held('ubuntu', digest)} is {digest_of(OTHER)}, not the listed {digest}"
                )

    def test_a_new_copy_without_a_child_fails(self) -> None:
        self.put_image("ubuntu")
        (self.registry / "drop-children").touch()
        self.assert_fails(f"cannot read {held('ubuntu', CHILD_DIGEST)}")

    def test_a_private_copy_fails_and_names_its_settings(self) -> None:
        self.put_image("ubuntu")
        self.put_image("rust")
        (self.registry / "private").touch()
        result, _ = self.run_mirror(row("ubuntu") + row("rust"))
        self.assertEqual(result.returncode, 1)
        for name in ("ubuntu", "rust"):
            self.assertIn(f"pigloros%2Fbase%2F{name}/settings", result.stderr)

    def test_a_source_with_another_digest_is_never_pushed(self) -> None:
        self.put(source("ubuntu"), OTHER)
        calls = self.assert_fails(f"not the listed {DIGEST}")
        self.assertFalse(any(call.startswith("create") for call in calls))

    def test_a_failure_does_not_stop_the_other_images(self) -> None:
        self.put_image("ubuntu")
        self.put_image("debian")
        calls = self.assert_fails(
            "not found", row("ubuntu") + row("rust") + row("debian")
        )
        self.assertIn(f"create --tag {copy('debian')} {source('debian')}", calls)
        self.assertIn(f"anonymous inspect --raw {held('debian', DIGEST)}", calls)
        self.assertNotIn(f"anonymous inspect --raw {held('rust', DIGEST)}", calls)
        self.assertEqual(self.waits(), [])

    def test_a_refused_copy_fails_once_with_the_reason(self) -> None:
        self.put_image("ubuntu")
        (self.registry / "refuse").touch()
        calls = self.assert_fails("toomanyrequests: Rate exceeded")
        self.assertEqual(sum(call.startswith("create") for call in calls), 1)
        self.assertEqual(self.waits(), [])

    def test_a_rate_limited_copy_is_tried_again_after_a_wait(self) -> None:
        self.put_image("rust")
        self.limit(f"{source('rust')} create", 2)
        result, calls = self.run_mirror(row("rust"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sum(call.startswith("create") for call in calls), 3)
        self.assertEqual(self.waits(), [60, 90])

    def test_a_rate_limited_read_is_tried_again(self) -> None:
        for reference in (copy("rust"), source("rust"), held("rust", CHILD_DIGEST)):
            with self.subTest(reference=reference):
                self.setUp()
                self.put_image("rust")
                self.limit(reference, 1)
                result, _ = self.run_mirror(row("rust"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.waits(), [60])

    def test_one_rate_limited_image_does_not_hold_back_the_others(self) -> None:
        self.put_image("rust")
        self.put_image("debian")
        self.limit(f"{source('rust')} create", 1)
        result, calls = self.run_mirror(row("rust") + row("debian"))
        self.assertEqual(result.returncode, 0, result.stderr)
        creates = [call.split()[2] for call in calls if call.startswith("create")]
        self.assertEqual(creates, [copy("rust"), copy("debian"), copy("rust")])
        self.assertEqual(self.waits(), [60])

    def test_a_rate_limit_that_outlasts_the_waits_fails(self) -> None:
        self.put_image("rust")
        self.put_image("debian")
        self.limit(f"{source('rust')} create", 100)
        rows = row("rust") + row("debian")
        result, calls = self.run_mirror(rows)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("ERROR: cannot copy", result.stderr)
        self.assertEqual(self.waits(), list(mirror.RETRY_WAITS))
        self.assertEqual(
            sum(call.startswith(f"create --tag {copy('rust')}") for call in calls),
            len(mirror.RETRY_WAITS) + 1,
        )
        self.assertIn(f"anonymous inspect --raw {held('debian', DIGEST)}", calls)

    def test_a_rate_limited_anonymous_read_is_not_a_private_copy(self) -> None:
        for times, status, waits in ((1, 0, [60]), (100, 1, list(mirror.RETRY_WAITS))):
            with self.subTest(times=times):
                self.setUp()
                self.put_image("rust")
                # Only the read without a login names the index by its digest.
                self.limit(held("rust", DIGEST), times)
                result, _ = self.run_mirror(row("rust"))
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(self.waits(), waits)
                self.assertIn("429 Too Many Requests", result.stderr)
                self.assertNotIn("make it public", result.stderr)

    def test_an_error_after_a_rate_limit_is_not_retried(self) -> None:
        self.put_image("rust")
        self.limit(f"{source('rust')} create", 1)
        (self.registry / "refuse").touch()
        calls = self.assert_fails("toomanyrequests: Rate exceeded", row("rust"))
        self.assertEqual(sum(call.startswith("create") for call in calls), 2)
        self.assertEqual(self.waits(), [60])

    def test_both_digests_of_a_moving_pin_are_copied(self) -> None:
        self.put_copy("ubuntu")
        newer = b'{"schemaVersion": 2, "manifests": []}'
        self.put(source("ubuntu", digest_of(newer)), newer)
        result, calls = self.run_mirror(row("ubuntu") + row("ubuntu", newer))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [call for call in calls if call.startswith("create")],
            [f"create --tag {copy('ubuntu', digest_of(newer))} {source('ubuntu', digest_of(newer))}"],
        )

    def test_a_copy_with_another_digest_fails(self) -> None:
        self.put_image("ubuntu")
        (self.registry / "rewrite").touch()
        self.assert_fails(f"not the listed {DIGEST}")


# The not-found and status entries are what `docker buildx imagetools inspect`
# printed against a registry, with the reference replaced. Three are constructed:
# "another reference not found", "a missing credential helper" and "a bare
# manifest unknown".
HEAD = "ERROR: unexpected status from HEAD request to https://ghcr.io/v2/a/manifests/1: "
ABSENT_REFERENCE = "ghcr.io/arceushui/pigloros/base/ubuntu:24.04-224a1869083a"
ERRORS = {
    "GHCR, package that does not exist": (True, f"ERROR: {ABSENT_REFERENCE}: not found"),
    "404 MANIFEST_UNKNOWN": (True, f"ERROR: {ABSENT_REFERENCE}: not found"),
    "404 NAME_UNKNOWN": (True, f"ERROR: {ABSENT_REFERENCE}: not found"),
    "401": (False, HEAD + "401 Unauthorized"),
    "403": (False, HEAD + "403 Forbidden"),
    "429": (False, HEAD + "429 Too Many Requests"),
    "500": (False, HEAD + "500 Internal Server Error"),
    "another reference not found": (False, "ERROR: ghcr.io/other/image:1: not found"),
    "a missing credential helper": (
        False,
        'error getting credentials - err: exec: "docker-credential-x": '
        "executable file not found in $PATH",
    ),
    "a bare manifest unknown": (False, "ERROR: manifest unknown: manifest unknown"),
}


LIMITED = "unexpected status from GET request to https://a/v2/b: 429 Too Many Requests"
RATE_LIMITS = {
    "the failed copy": (True, f"#1 [internal] pushing\n------\nERROR: copy: {LIMITED}\ntoomanyrequests: Quota"),
    "a HEAD": (True, HEAD + "429 Too Many Requests"),
    "401": (False, HEAD + "401 Unauthorized"),
    "403": (False, HEAD + "403 Forbidden"),
    "500": (False, HEAD + "500 Internal Server Error"),
    "another layer limited, ending on 403": (
        False,
        f"#1 ERROR: copy: {LIMITED}\nERROR: {LIMITED}\nERROR: " + HEAD + "403 Forbidden",
    ),
    "only the wording": (False, "ERROR: toomanyrequests: Rate exceeded"),
    "no error line": (False, LIMITED),
    "429 inside a digest": (False, "ERROR: sha256:429 Too Many Requests: not found"),
}


class Policy(unittest.TestCase):
    def test_only_a_429_is_a_rate_limit(self) -> None:
        for name, (limited, error) in RATE_LIMITS.items():
            with self.subTest(name=name):
                self.assertIs(mirror.is_rate_limited(error), limited)

    def test_the_waits_fit_inside_the_job(self) -> None:
        minutes = int(REVIEWED_WORKFLOW["jobs"]["mirror"]["timeout-minutes"])
        self.assertEqual(mirror.RETRY_WAITS[0], 60)
        self.assertLessEqual(sum(mirror.RETRY_WAITS), (minutes - 10) * 60)

    def test_only_a_404_on_the_reference_means_absent(self) -> None:
        for name, (absent, error) in ERRORS.items():
            with self.subTest(name=name):
                self.assertIs(mirror.is_absent(ABSENT_REFERENCE, error), absent)

    def test_exactly_the_approved_images_are_listed(self) -> None:
        # Everything listed becomes public for good: a new row is a reviewed
        # edit here too.
        self.assertEqual(mirror.read_list(mirror.LIST), list(APPROVED))
        self.assertEqual(mirror.DESTINATION, "ghcr.io/arceushui/pigloros/base")
        self.assertEqual(mirror.SOURCES, ("mirror.gcr.io/", "public.ecr.aws/"))

    def test_unusable_lists_are_refused(self) -> None:
        for name, rows in {
            "empty": "# nothing\n",
            "no digest": "ubuntu mirror.gcr.io/library/ubuntu 24.04\n",
            "short digest": "ubuntu mirror.gcr.io/library/ubuntu 24.04 sha256:abc\n",
            "Docker Hub": f"ubuntu docker.io/library/ubuntu 24.04 {DIGEST}\n",
            "Docker Hub registry": f"ubuntu registry-1.docker.io/library/ubuntu 24.04 {DIGEST}\n",
            "bare Docker Hub name": f"ubuntu library/ubuntu 24.04 {DIGEST}\n",
            "source with a digest": f"ubuntu {source('ubuntu')} 24.04 {DIGEST}\n",
            "name outside the prefix": f"../piglor mirror.gcr.io/library/ubuntu 24.04 {DIGEST}\n",
            "row twice": row("ubuntu") + row("ubuntu"),
            "digest under two tags": row("ubuntu") + row("ubuntu").replace(" 1 ", " 2 "),
            "two digests under one copy tag": row("ubuntu")
            + row("ubuntu").replace(DIGEST, DIGEST[:19] + "0" * 52),
        }.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                images = Path(directory) / "images.txt"
                images.write_text(rows, encoding="utf-8")
                with self.assertRaises(mirror.MirrorError):
                    mirror.read_list(images)

    def test_a_name_may_have_two_digests(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            images = Path(directory) / "images.txt"
            images.write_text(row("ubuntu") + row("ubuntu", OTHER), encoding="utf-8")
            self.assertEqual(
                [image.digest for image in mirror.read_list(images)],
                [DIGEST, digest_of(OTHER)],
            )

    def test_the_workflow_is_exactly_the_reviewed_one(self) -> None:
        workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        self.assertEqual(workflow, REVIEWED_WORKFLOW)

    def test_no_other_workflow_or_action_names_the_mirror(self) -> None:
        for path in (ROOT / ".github").rglob("*.y*ml"):
            if path == WORKFLOW:
                continue
            text = path.read_text(encoding="utf-8").replace(
                "scripts/test_mirror_pinned_images.py", ""
            )
            for name in ("mirror_pinned_images", "mirror-images", "mirror images"):
                self.assertNotIn(name, text, str(path))


if __name__ == "__main__":
    unittest.main()
