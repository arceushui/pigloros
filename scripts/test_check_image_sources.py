#!/usr/bin/env python3
"""The image source policy accepts the repository and rejects every new source."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from check_image_sources import problems

ROOT = Path(__file__).resolve().parent.parent
DIGEST = "@sha256:" + "a" * 64
BASE = "ghcr.io/arceushui/pigloros/base"
OURS = f"{BASE}/ubuntu{DIGEST}"
OTHER_DIGEST = "@sha256:" + "c" * 64
ROW = "ubuntu mirror.gcr.io/library/ubuntu 24.04 "
LIST = f"{ROW}{DIGEST[1:]}\n"
NEW_ROW = f"{ROW}{OTHER_DIGEST[1:]}\n"
WORKFLOW = ".github/workflows/x.yml"
JOB = "jobs:\n  a:\n    runs-on: ubuntu-24.04\n"
STEP = JOB + "    steps:\n"
PIN = "@" + "b" * 40 + "\n"
BUILDX = STEP + "      - uses: docker/setup-buildx-action" + PIN
BUILD = STEP + "      - uses: docker/build-push-action" + PIN + "        with:\n          context: .\n"
RUNNER = "scripts/run-isolated-test.sh"


def run_step(command: str) -> tuple[str, str]:
    return WORKFLOW, STEP + f"      - run: {command}\n"


def build_input(line: str) -> tuple[str, str]:
    return WORKFLOW, BUILD + f"          {line}\n"

REFUSED = {
    "job container": (WORKFLOW, JOB + "    container: ubuntu:24.04\n"),
    "job container mapping": (WORKFLOW, JOB + f"    container:\n      image: ubuntu{DIGEST}\n"),
    "service": (WORKFLOW, JOB + "    services:\n      db:\n        image: postgres:18\n"),
    "docker run step": (WORKFLOW, STEP + "      - run: docker run --rm ubuntu true\n"),
    "docker pull step": (WORKFLOW, STEP + "      - run: docker pull ubuntu\n"),
    "docker action": (WORKFLOW, STEP + f"      - uses: docker://ubuntu{DIGEST}\n"),
    "buildx default driver image": (WORKFLOW, BUILDX),
    "buildx unpinned driver image": (
        WORKFLOW,
        BUILDX + "        with:\n          driver-opts: image=moby/buildkit:buildx-stable-1\n",
    ),
    "buildx build contexts": build_input("build-contexts: a=docker-image://ubuntu"),
    "buildx another driver input": (
        WORKFLOW,
        BUILDX + f"        with:\n          driver-opts: image={OURS}\n          driver: kubernetes\n",
    ),
    "build with an SBOM": build_input("sbom: true"),
    "build with an SBOM attestation": build_input("attests: type=sbom"),
    "build arguments": build_input("build-args: BUILDKIT_SYNTAX=docker/dockerfile:1"),
    "build of another context": (WORKFLOW, BUILD.replace("context: .", "context: https://a/b.git")),
    "QEMU setup action": (WORKFLOW, STEP + "      - uses: docker/setup-qemu-action" + PIN),
    "bake action": (WORKFLOW, STEP + "      - uses: Docker/bake-action" + PIN),
    "docker reusable workflow": (WORKFLOW, "jobs:\n  a:\n    uses: docker/builder/w.yml" + PIN),
    "buildx create": run_step("docker buildx create --use"),
    "docker by path": run_step("/usr/bin/docker run ubuntu"),
    "docker host option": run_step("docker -H unix:///a.sock pull ubuntu"),
    "docker config option": run_step("docker --config /tmp/a run ubuntu"),
    "docker build from stdin": run_step("echo FROM ubuntu | docker build -"),
    "docker build context": run_step("docker build --build-context a=docker-image://ubuntu ."),
    "docker compose": run_step("docker-compose up"),
    "docker after another command": run_step("docker stop pigloros-smoke && docker pull ubuntu"),
    "a listed copy by hand": run_step(f"docker pull {OURS}"),
    "docker held in a variable": ("scripts/a.sh", "engine=docker\n\"$engine\" pull ubuntu\n"),
    "comment ending in a backslash": ("scripts/a.sh", "# a \\\ndocker pull ubuntu\n"),
    "a reviewed line elsewhere": ("scripts/a.sh", "docker stop pigloros-smoke\n"),
    "script without a suffix": ("tools/go", "#!/usr/bin/env bash\ndocker pull ubuntu\n"),
    "Makefile": ("Makefile", "a:\n\tdocker pull ubuntu\n"),
    "compose under another name": ("deploy/stack.yml", "services:\n  db:\n    image: postgres:18\n"),
    "ONBUILD COPY": ("Dockerfile", f"FROM {OURS}\nONBUILD COPY --from=nginx /a /b\n"),
    "comment inside a continued COPY": (
        "Dockerfile",
        f"FROM {OURS}\nCOPY \\\n# a\n  --from=nginx /a /b\n",
    ),
    "another digest of a listed image": ("Dockerfile", f"FROM {BASE}/ubuntu{OTHER_DIGEST}\n"),
    "unlisted copy": ("Dockerfile", f"FROM {BASE}/alpine{DIGEST}\n"),
    "another tag of a listed image": ("Dockerfile", f"FROM {BASE}/ubuntu:22.04{DIGEST}\n"),
    "builder digest that moved": (
        ".github/workflows/deploy.yml",
        BUILDX + f"        with:\n          driver-opts: image={BASE}/ubuntu{OTHER_DIGEST}\n",
    ),
    "assigned digest that moved": (RUNNER, f"readonly ISOLATION_IMAGE='{BASE}/ubuntu{OTHER_DIGEST}'\n"),
    "composite action": (
        ".github/actions/a/action.yml",
        "runs:\n  using: composite\n  steps:\n    - run: docker pull ubuntu\n      shell: bash\n",
    ),
    "docker container action": (
        "tools/action.yaml",
        "runs:\n  using: docker\n  image: docker://ubuntu:24.04\n",
    ),
    "second Dockerfile": ("tools/Dockerfile.extra", f"FROM ubuntu{DIGEST}\n"),
    "Amazon ECR Public": ("Dockerfile", f"FROM public.ecr.aws/docker/library/ubuntu{DIGEST}\n"),
    "mirror.gcr.io": ("Dockerfile", f"FROM mirror.gcr.io/library/ubuntu{DIGEST}\n"),
    "another GHCR owner": ("Dockerfile", f"FROM ghcr.io/other/pigloros/base/ubuntu{DIGEST}\n"),
    "FROM after a tab": ("Dockerfile", "from\tbusybox\n"),
    "unpinned listed source": ("Dockerfile", "FROM ghcr.io/arceushui/pigloros/base/ubuntu:24.04\n"),
    "FROM a build argument": ("Dockerfile", "ARG BASE\nFROM ${BASE}\n"),
    "syntax frontend": ("Dockerfile", f"# syntax=docker/dockerfile:1\nFROM {OURS}\n"),
    "COPY --from": ("Dockerfile", f"FROM {OURS}\nCOPY --from=nginx:1 /a /b\n"),
    "RUN --mount from": (
        "Dockerfile",
        f"FROM {OURS}\nRUN --mount=type=bind,from=busybox,target=/x true\n",
    ),
    "compose image": ("docker-compose.yml", "services:\n  db:\n    image: postgres:18\n"),
    "compose inline Dockerfile": (
        "compose.yaml",
        "services:\n  a:\n    build:\n      dockerfile_inline: FROM ubuntu\n",
    ),
    "script docker run": ("scripts/a.sh", "docker run ubuntu true\n"),
    "script continued run": ("scripts/a.sh", "docker run --rm \\\n  ubuntu true\n"),
    "script container pull": ("scripts/a.sh", "docker image pull ubuntu\n"),
    "script variable image": ("scripts/a.sh", 'docker pull "$image"\n'),
    "script unreadable option": ("scripts/a.sh", f"docker run --new-option {OURS} ubuntu\n"),
    "extra pull in a runner": (
        RUNNER,
        '"${docker[@]}" pull --quiet ubuntu:24.04\n',
    ),
    "nix container": (
        "deploy/a.nix",
        'virtualisation.oci-containers.containers.a.image = "nginx";\n',
    ),
    "broken compose": ("deploy/stack.yml", "services:\n  a: [\n"),
    "broken workflow": (WORKFLOW, "jobs: [\n"),
    "nix image pull": ("deploy/a.nix", "pkgs.dockerTools.pullImage { imageName = \"a\"; }\n"),
}
ACCEPTED = {
    "listed digest everywhere": (
        WORKFLOW,
        JOB + f"    container: {OURS}\n    steps:\n      - uses: docker://{OURS}\n",
    ),
    "tagged listed copy": ("Dockerfile", f"FROM {BASE}/ubuntu:24.04{DIGEST}\n"),
    "reviewed build": (WORKFLOW, BUILD),
    "reviewed line": (
        ".github/workflows/ci.yml",
        STEP + "      - run: |\n          docker stop   pigloros-smoke\n",
    ),
    "a template that is not YAML": ("deploy/chart.yaml", "a: {{ b }}\n{% c %}\n"),
    "an empty compose service": ("docker-compose.yml", "services:\n  a:\n  b:\n    build: .\n"),
    "a comment about docker": ("scripts/a.sh", "# docker pull ubuntu\n"),
    "words that only contain docker": run_step("cat /var/run/docker.sock docker-build.txt"),
    "stage references": (
        "Dockerfile",
        f"FROM {OURS} AS builder\nFROM builder AS next\nCOPY --from=builder /a /b\n",
    ),
}


class ImageSourcePolicy(unittest.TestCase):
    def check(self, path: str, text: str, rows: str = LIST) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text, encoding="utf-8")
            listing = Path(directory) / ".github/pinned-images.txt"
            listing.parent.mkdir(exist_ok=True)
            listing.write_text(rows, encoding="utf-8")
            for command in (["init", "--quiet"], ["add", "--force", "."]):
                subprocess.run(["git", "-C", directory, *command], check=True)
            return problems(Path(directory))

    def test_the_repository_satisfies_the_policy(self) -> None:
        self.assertEqual(problems(ROOT), [])

    def test_every_unlisted_source_is_refused(self) -> None:
        for name, (path, text) in REFUSED.items():
            with self.subTest(name=name):
                self.assertEqual(len(self.check(path, text)), 1)

    def test_listed_and_local_images_are_accepted(self) -> None:
        for name, (path, text) in ACCEPTED.items():
            with self.subTest(name=name):
                self.assertEqual(self.check(path, text), [])


    def test_a_pin_moves_in_two_pull_requests(self) -> None:
        old = f"FROM {OURS}\n"
        new = f"FROM {BASE}/ubuntu{OTHER_DIGEST}\n"
        # The new digest is refused until it has a row.
        self.assertTrue(self.check("Dockerfile", new))
        # First: add the row and leave the references, so main can publish it.
        self.assertEqual(self.check("Dockerfile", old, LIST + NEW_ROW), [])
        # Second: switch the references and drop the old row.
        self.assertEqual(self.check("Dockerfile", new, NEW_ROW), [])
        self.assertTrue(self.check("Dockerfile", old, NEW_ROW))

    def test_a_digest_in_no_row_is_refused(self) -> None:
        unlisted = f"FROM {BASE}/ubuntu@sha256:{'d' * 64}\n"
        self.assertEqual(len(self.check("Dockerfile", unlisted, LIST + NEW_ROW)), 1)

    def test_a_row_or_copy_tag_may_not_repeat(self) -> None:
        for name, rows in {
            "row twice": LIST + LIST,
            "digest under two tags": LIST + LIST.replace("24.04", "24.10"),
            "two digests under one copy tag": LIST + LIST.replace(DIGEST[1:], DIGEST[1:20] + "0" * 52),
        }.items():
            with self.subTest(name=name):
                found = self.check("Dockerfile", f"FROM {OURS}\n", rows)
                self.assertTrue(found[0].startswith(".github/pinned-images.txt: "), found)

    def test_a_refusal_says_where_to_allow_it(self) -> None:
        for name, (path, text) in REFUSED.items():
            if name == "broken workflow":
                continue
            with self.subTest(name=name):
                self.assertRegex(
                    self.check(path, text)[0],
                    r"; after checking .*(check_image_sources\.py|pinned-images\.txt)",
                )

    def test_only_tracked_files_are_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["git", "-C", directory, "init", "--quiet"], check=True)
            (Path(directory) / "Dockerfile").write_text("FROM ubuntu\n", encoding="utf-8")
            self.assertEqual(problems(Path(directory)), [])


if __name__ == "__main__":
    unittest.main()
