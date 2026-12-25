#!/usr/bin/env python3
"""Copy each listed image, as its whole multi-arch index, to this project's GHCR.

The source and the copy must both be exactly the listed digest. A copy that
already exists is left alone. Nothing is retried: the first failure stops the
run, and running it again continues with what is missing.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

LIST = Path(__file__).resolve().parent.parent / ".github/pinned-images.txt"
DESTINATION = "ghcr.io/arceushui/pigloros/base"
# Docker Hub itself is absent: its limit on anonymous pulls fails whole runs.
SOURCES = ("mirror.gcr.io/", "public.ecr.aws/")
NAME = re.compile(r"[a-z][a-z0-9-]*")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class MirrorError(Exception):
    """The list is wrong, or an image is not what the list says."""


class Image(NamedTuple):
    name: str
    source: str
    tag: str
    digest: str

    @property
    def source_reference(self) -> str:
        return f"{self.source}@{self.digest}"

    @property
    def copy_reference(self) -> str:
        # The digest is part of the tag, so a new pin never moves an old tag
        # and leaves the old copy untagged.
        return f"{DESTINATION}/{self.name}:{self.tag}-{self.digest[7:19]}"


def read_list(path: Path) -> list[Image]:
    images = []
    for line in path.read_text(encoding="utf-8").splitlines():
        words = line.split("#", 1)[0].split()
        if not words:
            continue
        if len(words) != 4:
            raise MirrorError(f"expected name, source, tag and digest: {line}")
        image = Image(*words)
        if not (
            NAME.fullmatch(image.name)
            and image.source.startswith(SOURCES)
            and "@" not in image.source
            and TAG.fullmatch(image.tag)
            and DIGEST.fullmatch(image.digest)
        ):
            raise MirrorError(f"unusable entry: {line}")
        images.append(image)
    if not images or len({image.name for image in images}) != len(images):
        raise MirrorError("the list must name at least one image, each name once")
    return images


def imagetools(*arguments: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["docker", "buildx", "imagetools", *arguments], check=False, capture_output=True
    )


def manifest_digest(reference: str) -> tuple[str | None, str]:
    """The digest of the manifest `reference` names, or None and Docker's error."""
    result = imagetools("inspect", "--raw", reference)
    if result.returncode != 0:
        return None, result.stderr.decode("utf-8", "replace").strip()
    return "sha256:" + hashlib.sha256(result.stdout).hexdigest(), ""


def require_digest(reference: str, digest: str) -> None:
    found, error = manifest_digest(reference)
    if found != digest:
        raise MirrorError(f"{reference} is not {digest}: {found or error}")


def mirror(image: Image) -> None:
    if manifest_digest(image.copy_reference)[0] == image.digest:
        print(f"present: {image.copy_reference} {image.digest}", flush=True)
        return
    require_digest(image.source_reference, image.digest)
    result = imagetools("create", "--tag", image.copy_reference, image.source_reference)
    if result.returncode != 0:
        error = result.stderr.decode("utf-8", "replace").strip()
        raise MirrorError(f"cannot copy {image.source_reference}: {error}")
    require_digest(image.copy_reference, image.digest)
    print(f"copied: {image.source_reference} to {image.copy_reference}", flush=True)


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else LIST
    try:
        for image in read_list(path):
            mirror(image)
    except (MirrorError, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
