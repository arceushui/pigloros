#!/usr/bin/env python3
"""The image source policy accepts the repository and rejects every new source."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from check_image_sources import problems

ROOT = Path(__file__).resolve().parent.parent
DIGEST = "@sha256:" + "a" * 64
OURS = f"ghcr.io/arceushui/pigloros/base/ubuntu{DIGEST}"
WORKFLOW = ".github/workflows/x.yml"
JOB = "jobs:\n  a:\n    runs-on: ubuntu-24.04\n"
STEP = JOB + "    steps:\n"
BUILDX = STEP + "      - uses: docker/setup-buildx-action@" + "b" * 40 + "\n"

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
    "buildx build contexts": (
        WORKFLOW,
        STEP + "      - uses: docker/build-push-action@" + "b" * 40
        + "\n        with:\n          build-contexts: a=docker-image://ubuntu\n",
    ),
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
        "scripts/run-isolated-test.sh",
        '"${docker[@]}" pull --quiet ubuntu:24.04\n',
    ),
    "nix image pull": ("deploy/a.nix", "pkgs.dockerTools.pullImage { imageName = \"a\"; }\n"),
}
ACCEPTED = {
    "listed digest everywhere": (
        WORKFLOW,
        JOB + f"    container: {OURS}\n    steps:\n      - uses: docker://{OURS}\n"
        f"      - run: docker pull {OURS}\n",
    ),
    "locally built image": (WORKFLOW, STEP + "      - run: docker run --rm pigloros-gateway:ci\n"),
    "stage references": (
        "Dockerfile",
        f"FROM {OURS} AS builder\nFROM builder AS next\nCOPY --from=builder /a /b\n",
    ),
}


class ImageSourcePolicy(unittest.TestCase):
    def check(self, path: str, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text, encoding="utf-8")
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


if __name__ == "__main__":
    unittest.main()
