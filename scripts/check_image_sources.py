#!/usr/bin/env python3
"""Refuse a container image that does not come from a listed source by digest.

Scans workflows, composite actions, Dockerfiles, compose files, Nix files and
shell scripts. What it cannot read it refuses, so a new form of Docker use is
added here in the same review.
"""

from __future__ import annotations

import re
import shlex
import sys
from collections.abc import Iterator
from pathlib import Path

import yaml

# Docker Hub is absent: its limit on anonymous pulls fails whole CI runs.
ALLOWED_SOURCES = (
    "public.ecr.aws/docker/library/",
    "mirror.gcr.io/library/",
    "mirror.gcr.io/moby/buildkit",
)
PINNED = re.compile(r"[^\s@$]+@sha256:[0-9a-f]{64}")
# Images built earlier in the same job or by the script's caller.
LOCAL_IMAGES = re.compile(r"pigloros-gateway:(ci|\$\{\{ inputs\.environment \}\})")
# The only variables that may name an image, each in the one script that owns
# it. The isolated runners' own checker pins what they hold.
REVIEWED_VARIABLES = {
    "scripts/run-isolated-test.sh": {"$image", "$ISOLATION_IMAGE"},
    "scripts/run-isolated-with-net-admin-test.sh": {"$image", "$ISOLATION_IMAGE"},
    "scripts/check-gateway-image-notices.sh": {"${image}"},
}
RUNNER_ARGUMENTS = "${docker_arguments[@]}"
SKIPPED_DIRECTORIES = {".git", "target", "node_modules"}

# `docker pull`, `docker run`, `"${docker[@]}" pull` and the same under
# `docker container`/`docker image`.
DOCKER_COMMAND = re.compile(
    r"(?<![\w./-])(?:docker|podman|\"?\$\{docker\[@\]\}\"?)\s+"
    r"(?:(?:container|image)\s+)?(run|create|pull)(?![\w-])(.*)"
)
FLAGS = {"--rm", "-d", "-i", "-t", "-it", "--init", "--read-only", "--quiet", "-q"}
VALUE_FLAGS = {"--name", "-p", "--entrypoint", "-e", "--env", "--pull", "--network"}


def allowed(reference: str) -> bool:
    return PINNED.fullmatch(reference) is not None and reference.startswith(ALLOWED_SOURCES)


def shell_image(words: list[str]) -> str | None:
    """The image argument of `docker run|create|pull`, or None if unreadable."""
    index = 0
    while index < len(words):
        word = words[index]
        if word in FLAGS or word == RUNNER_ARGUMENTS:
            index += 1
        elif word in VALUE_FLAGS:
            index += 2
        elif word.startswith("-"):
            return None
        else:
            return word
    return None


def shell_problems(text: str, path: str) -> Iterator[str]:
    for line in text.replace("\\\n", " ").splitlines():
        if line.lstrip().startswith("#"):
            continue
        for command in DOCKER_COMMAND.finditer(line):
            # Expressions hold spaces; keep each one word.
            rest = re.sub(r"\$\{\{ *([\w.]+) *\}\}", r"${{\1}}", command.group(2))
            try:
                lexer = shlex.shlex(rest, posix=True, punctuation_chars=";&|<>")
                lexer.whitespace_split = True
                words = list(lexer)
            except ValueError:
                words = []
            image = shell_image(words)
            if image is not None:
                image = re.sub(r"\$\{\{([\w.]+)\}\}", r"${{ \1 }}", image)
            if image is None or not (
                allowed(image)
                or LOCAL_IMAGES.fullmatch(image)
                or image in REVIEWED_VARIABLES.get(path, set())
            ):
                yield f"docker {command.group(1)} of an unlisted image: {line.strip()}"


def dockerfile_problems(text: str) -> Iterator[str]:
    stages: set[str] = set()
    joined = re.sub(r"\\[ \t]*\n", " ", text)
    for line in joined.splitlines():
        directive = re.match(r"\s*#\s*syntax\s*=\s*(\S+)", line, re.I)
        if directive and not allowed(directive.group(1)):
            yield f"syntax frontend from an unlisted source: {directive.group(1)}"
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        instruction = words[0].upper()
        sources: list[str] = []
        if instruction == "FROM":
            arguments = [word for word in words[1:] if not word.startswith("--")]
            sources = arguments[:1] or [""]
            if len(arguments) == 3 and arguments[1].upper() == "AS":
                stage = arguments[2].lower()
            else:
                stage = None
        elif instruction in {"COPY", "ADD"}:
            sources = [word[7:] for word in words if word.startswith("--from=")]
        elif instruction == "RUN":
            sources = [
                option[5:]
                for word in words
                if word.startswith("--mount=")
                for option in word[8:].split(",")
                if option.startswith("from=")
            ]
        for source in sources:
            if not (allowed(source) or source.lower() in stages):
                yield f"{instruction} takes an unlisted image: {source}"
        if instruction == "FROM" and stage:
            stages.add(stage)


def buildx_problems(step: dict) -> Iterator[str]:
    options = step.get("with") or {}
    if options.get("driver") == "docker":
        return
    images = [
        option.strip()[6:]
        for option in re.split(r"[\n,]", str(options.get("driver-opts", "")))
        if option.strip().startswith("image=")
    ]
    if len(images) != 1 or not allowed(images[0]):
        yield f"setup-buildx needs a builder image from a listed source: {images}"


def step_problems(step: dict, path: str) -> Iterator[str]:
    uses = str(step.get("uses", ""))
    if uses.startswith("docker://") and not allowed(uses.removeprefix("docker://")):
        yield f"Docker action from an unlisted source: {uses}"
    if uses.startswith("docker/setup-buildx-action@"):
        yield from buildx_problems(step)
    if uses.startswith("docker/build-push-action@") and "build-contexts" in (
        step.get("with") or {}
    ):
        yield "build-contexts can replace a base image and is not reviewed"
    if "run" in step:
        yield from shell_problems(str(step["run"]), path)


def container_image(value: object) -> str:
    return str(value.get("image", "") if isinstance(value, dict) else value)


def workflow_problems(document: object, path: str) -> Iterator[str]:
    """Problems of a workflow or of a composite or Docker action."""
    if not isinstance(document, dict):
        yield "is not a YAML mapping"
        return
    for job in (document.get("jobs") or {}).values():
        containers = list((job.get("services") or {}).values())
        if "container" in job:
            containers.append(job["container"])
        for container in containers:
            if not allowed(container_image(container)):
                yield f"job container from an unlisted source: {container_image(container)}"
        for step in job.get("steps") or []:
            yield from step_problems(step, path)
    runs = document.get("runs") or {}
    image = str(runs.get("image", ""))
    if image.startswith("docker://") and not allowed(image.removeprefix("docker://")):
        yield f"Docker action from an unlisted source: {image}"
    for step in runs.get("steps") or []:
        yield from step_problems(step, path)


def compose_problems(document: object) -> Iterator[str]:
    services = document.get("services") if isinstance(document, dict) else None
    for service in (services or {}).values():
        build = service.get("build")
        if "image" in service and not allowed(str(service["image"])):
            yield f"compose image from an unlisted source: {service['image']}"
        if isinstance(build, dict):
            if "dockerfile_inline" in build:
                yield from dockerfile_problems(str(build["dockerfile_inline"]))
            if "additional_contexts" in build:
                yield "additional_contexts can replace a base image and is not reviewed"


def file_problems(file: Path, path: str) -> Iterator[str]:
    name = file.name.lower()
    yaml_file = file.suffix in {".yml", ".yaml"}
    is_action = name in {"action.yml", "action.yaml"}
    is_workflow = yaml_file and path.startswith(".github/workflows/")
    is_compose = yaml_file and name.startswith(("docker-compose", "compose"))
    is_dockerfile = "dockerfile" in name or "containerfile" in name
    is_shell = file.suffix in {".sh", ".bash", ".ps1"} or path.startswith(".githooks/")
    if not (is_action or is_workflow or is_compose or is_dockerfile or is_shell or file.suffix == ".nix"):
        return
    text = file.read_text(encoding="utf-8")
    if is_dockerfile:
        yield from dockerfile_problems(text)
    elif is_shell:
        yield from shell_problems(text, path)
    elif file.suffix == ".nix":
        if "dockerTools.pullImage" in text:
            yield "dockerTools.pullImage is not a reviewed image source"
    else:
        document = yaml.safe_load(text)
        if is_compose:
            yield from compose_problems(document)
        else:
            yield from workflow_problems(document, path)


def problems(root: Path) -> list[str]:
    found = []
    for file in sorted(root.rglob("*")):
        relative = file.relative_to(root)
        if SKIPPED_DIRECTORIES.intersection(relative.parts) or not file.is_file():
            continue
        path = relative.as_posix()
        found.extend(f"{path}: {problem}" for problem in file_problems(file, path))
    return found


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    found = problems(root)
    for problem in found:
        print(f"ERROR: {problem}", file=sys.stderr)
    if not found:
        print("Container image source policy OK.")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
