#!/usr/bin/env python3
"""Copy each listed image, as its whole multi-arch index, to this project's GHCR.

The source and the copy must both be exactly the listed digest. A copy that
already exists is left alone, and only one reported absent is created. Every
manifest of an index must be there, and every copy must be readable without a
login. An image a registry rate-limits is tried again after a wait, and Docker
skips what GHCR already holds. No other failure is retried, and no failure
stops the other images.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

LIST = Path(__file__).resolve().parent.parent / ".github/pinned-images.txt"
DESTINATION = "ghcr.io/arceushui/pigloros/base"
# Docker Hub itself is absent: its limit on anonymous pulls fails whole runs.
SOURCES = ("mirror.gcr.io/", "public.ecr.aws/")
NAME = re.compile(r"[a-z][a-z0-9-]*")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
RATE_LIMITED = re.compile(
    r"unexpected status from [A-Z]+ request to \S+: 429 Too Many Requests$"
)
# Seconds. A source's quota is counted by the minute, and Docker prints no
# Retry-After. The sum leaves the job's time limit room for the copying.
RETRY_WAITS = (60, 90, 120, 180, 240, 300)
PACKAGE_SETTINGS = "https://github.com/users/arceushui/packages/container/pigloros%2Fbase%2F"


class MirrorError(Exception):
    """The list is wrong, or an image is not what the list says."""


class RateLimitedError(MirrorError):
    """A registry asked for fewer requests."""


class Image(NamedTuple):
    name: str
    source: str
    tag: str
    digest: str

    @property
    def source_reference(self) -> str:
        return f"{self.source}@{self.digest}"

    @property
    def repository(self) -> str:
        return f"{DESTINATION}/{self.name}"

    @property
    def copy_reference(self) -> str:
        # The digest is part of the tag, so a new pin never moves an old tag
        # and leaves the old copy untagged.
        return f"{self.repository}:{self.tag}-{self.digest[7:19]}"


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
    # A name may have several digests, as while a pin moves.
    digests = {(image.name, image.digest) for image in images}
    tags = {image.copy_reference for image in images}
    if not images or len(digests) != len(images) or len(tags) != len(images):
        raise MirrorError("the list must name at least one image, each copy once")
    return images


def imagetools(
    *arguments: str, environment: dict[str, str] | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["docker", "buildx", "imagetools", *arguments],
        check=False,
        capture_output=True,
        env=environment,
    )


def error_text(result: subprocess.CompletedProcess[bytes]) -> str:
    return result.stderr.decode("utf-8", "replace").strip()


def is_rate_limited(error: str) -> bool:
    """Whether the failure Docker ended with is a 429."""
    # Progress lines can report other layers, so only the last error counts.
    final = [line for line in error.splitlines() if line.startswith("ERROR: ")]
    return bool(final) and RATE_LIMITED.search(final[-1]) is not None


def failure(message: str, error: str) -> MirrorError:
    kind = RateLimitedError if is_rate_limited(error) else MirrorError
    return kind(f"{message}: {error}")


def digest_of(manifest: bytes) -> str:
    return "sha256:" + hashlib.sha256(manifest).hexdigest()


def is_absent(reference: str, error: str) -> bool:
    """Whether Docker's error says that the registry has no such manifest."""
    # Docker prints this for a 404, whichever error code the registry sends.
    return f"{reference}: not found" in error


def read_manifest(reference: str, environment: dict[str, str] | None = None) -> bytes:
    result = imagetools("inspect", "--raw", reference, environment=environment)
    if result.returncode != 0:
        raise failure(f"cannot read {reference}", error_text(result))
    return result.stdout


def require_digest(reference: str, digest: str, manifest: bytes) -> None:
    found = digest_of(manifest)
    if found != digest:
        raise MirrorError(f"{reference} is {found}, not the listed {digest}")


def require_children(image: Image, manifest: bytes) -> None:
    """Every manifest an index names must be in the copy too."""
    for child in json.loads(manifest).get("manifests", []):
        reference = f"{image.repository}@{child['digest']}"
        require_digest(reference, child["digest"], read_manifest(reference))


def mirror(image: Image) -> None:
    existing = imagetools("inspect", "--raw", image.copy_reference)
    if existing.returncode == 0:
        require_digest(image.copy_reference, image.digest, existing.stdout)
        require_children(image, existing.stdout)
        print(f"present: {image.copy_reference} {image.digest}", flush=True)
        return
    error = error_text(existing)
    if not is_absent(image.copy_reference, error):
        raise failure(f"cannot tell whether {image.copy_reference} exists", error)
    require_digest(
        image.source_reference, image.digest, read_manifest(image.source_reference)
    )
    result = imagetools("create", "--tag", image.copy_reference, image.source_reference)
    if result.returncode != 0:
        raise failure(f"cannot copy {image.source_reference}", error_text(result))
    manifest = read_manifest(image.copy_reference)
    require_digest(image.copy_reference, image.digest, manifest)
    require_children(image, manifest)
    print(f"copied: {image.source_reference} to {image.copy_reference}", flush=True)


def require_public(image: Image) -> None:
    """Fail unless the copy can be read with no login at all."""
    reference = f"{image.repository}@{image.digest}"
    with tempfile.TemporaryDirectory() as empty:
        # An empty Docker configuration holds no credentials.
        environment = {**os.environ, "DOCKER_CONFIG": empty}
        environment.pop("DOCKER_AUTH_CONFIG", None)
        try:
            require_digest(reference, image.digest, read_manifest(reference, environment))
        except RateLimitedError:
            # Says nothing about who may read the copy.
            raise
        except MirrorError as error:
            raise MirrorError(
                f"not readable without a login: {error}\n"
                f"  make it public: {PACKAGE_SETTINGS}{image.name}/settings"
            ) from error


def mirror_all(images: list[Image]) -> list[Image]:
    """Return the images now in place, after trying every one."""
    copied = []
    waiting = images
    errors: list[Exception] = []
    for wait in (0, *RETRY_WAITS):
        if wait:
            names = ", ".join(image.name for image in waiting)
            print(f"rate limited: trying {names} again in {wait} s", flush=True)
            time.sleep(wait)
        limited = []
        errors = []
        for image in waiting:
            try:
                mirror(image)
                require_public(image)
                copied.append(image)
            except RateLimitedError as error:
                print(f"rate limited: {error}", file=sys.stderr, flush=True)
                limited.append(image)
                errors.append(error)
            except (MirrorError, OSError, ValueError) as error:
                print(f"ERROR: {error}", file=sys.stderr, flush=True)
        waiting = limited
        if not waiting:
            break
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr, flush=True)
    return copied


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else LIST
    try:
        images = read_list(path)
        copied = mirror_all(images)
    except (MirrorError, OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if len(copied) != len(images):
        return 1
    print("every copy is readable without a login", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
