#!/usr/bin/env python3
"""Refuse a container image that is not one of this project's copies by digest.

Scans the tracked workflows, composite actions, Dockerfiles, compose files,
Makefiles and shell scripts; in Nix files it refuses `dockerTools.pullImage` and
`oci-containers`, and checks mentions of the copies. A `docker` command in a `run:` step, script
or Makefile must be one of the reviewed lines below, and a `docker/*` action one
of those listed with its inputs, so a new use is added here in the same review.

Out of scope: Docker started by Python or another program; an image named at run
time through a variable of a reviewed line; other image tools (such as skopeo or
kind); actions and reusable workflows outside `docker/*` that pull images
themselves; generated files; and shell written to hide the word `docker`.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import yaml

# Only this project's own copies: any other registry's limit on anonymous
# pulls is shared with strangers and fails whole CI runs.
ALLOWED_SOURCES = ("ghcr.io/arceushui/pigloros/base/",)
LIST = ".github/pinned-images.txt"
PINNED = re.compile(r"(?P<name>[a-z0-9-]+)(?::(?P<tag>[\w.-]+))?@(?P<digest>sha256:[0-9a-f]{64})")
REFERENCE = re.compile(re.escape(ALLOWED_SOURCES[0]) + r"""[^\s'",;)]*""")
# How each refusal ends: where a harmless use is allowed.
ADD_LINE = "; after checking its image, add it to REVIEWED_LINES in scripts/check_image_sources.py"
ADD_ACTION = (
    "; after checking what it pulls, add it to REVIEWED_ACTIONS in scripts/check_image_sources.py"
)
ADD_IMAGE = f"; after checking the image, add its row to {LIST} and use the copy by digest"
EXTEND = "; after checking what it pulls, teach scripts/check_image_sources.py this form"
# The word `docker` as a command, also after a path or as `"${docker[@]}"`.
DOCKER_WORD = re.compile(
    r"(?<![\w.$-])(?:docker(?:-compose)?|podman)(?:\.exe)?(?![\w./:-])"
)
SHELL_SHEBANG = re.compile(r"#!.*\b(?:ba|da|z)?sh\b")

RUNNER_LINES = (
    "local docker=(",
    'DOCKER_HOST="$DOCKER_SOCKET" docker',
    'DOCKER_HOST="$DOCKER_SOCKET" timeout --kill-after=2s 10s docker',
    '"${docker[@]}" inspect "$CONTAINER_NAME"',
    '"${docker[@]}" rm -f "$CONTAINER_NAME"',
    '"${docker[@]}" ps -a',
    '"${docker[@]}" events --since "$1" --until "$2"',
    '"${docker[@]}" info',
    'if timeout --kill-after=2s 10s "${docker[@]}" image inspect "$ISOLATION_IMAGE"'
    " >/dev/null 2>&1; then",
    'if timeout --kill-after=5s "$PULL_SECONDS" "${docker[@]}" pull --quiet'
    ' "$ISOLATION_IMAGE" >&2; then',
)
RUNNER_START = (
    'timeout --signal=TERM --kill-after=5s "$DOCKER_SECONDS" env -i'
    ' "PATH=$RUNNER_PATH" HOME=/nonexistent "DOCKER_HOST=$DOCKER_SOCKET"'
    ' docker run --pull never "${docker_arguments[@]}" "$ISOLATION_IMAGE"'
    ' timeout --preserve-status --signal=TERM --kill-after=5s "$TEST_SECONDS"'
)
SMOKE_RUN = "docker run --rm -d -p 8080:8080 --name pigloros-smoke pigloros-gateway:"
# Every `docker` line of the repository, by file, continuations joined and
# spacing collapsed. The isolated runners' own checker pins what they hold.
REVIEWED_LINES = {
    ".github/workflows/ci.yml": {
        "docker image ls --digests",
        SMOKE_RUN + "ci",
        "docker stop pigloros-smoke",
        # The clean-room client's own tests: no network, two read-only folders and Python.
        'docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL'
        ' --security-opt no-new-privileges --user 65534:65534 --workdir /client'
        ' --volume "${PWD}/clients/clean-room-cli:/client:ro"'
        ' --volume "${PWD}/contracts/gateway/v1:/contract:ro"'
        ' --volume "${pythonLocation}:${pythonLocation}:ro"'
        ' --env PIGLOROS_CONTRACT=/contract --env LD_LIBRARY_PATH="${pythonLocation}/lib"'
        ' ghcr.io/arceushui/pigloros/base/ubuntu@sha256:224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254'
        ' "${pythonLocation}/bin/python3" -I -B -m unittest',
    },
    ".github/workflows/deploy.yml": {
        SMOKE_RUN + "${{ inputs.environment }}",
        "docker stop pigloros-smoke",
    },
    "deploy/systemd/piglor-gateway-resident-keys.sh": {
        # Paths that the unit hides; nothing runs or pulls an image.
        '"InaccessiblePaths=-/run/docker.sock -/run/docker -/run/cri-dockerd.sock'
        ' -/run/containerd -/run/buildkit -/run/podman -/run/crio -/run/k3s"',
    },
    "deploy/systemd/piglor-provenance-keys.sh": {
        # The same hidden paths as of the resident key script.
        '"InaccessiblePaths=-/run/docker.sock -/run/docker -/run/cri-dockerd.sock'
        ' -/run/containerd -/run/buildkit -/run/podman -/run/crio -/run/k3s"',
    },
    "scripts/check-gateway-image-notices.sh": {
        'docker run --rm --entrypoint sh "${image}" -c "${inspect}" sh'
        ' "${dir}/THIRD-PARTY-NOTICES.txt" "${dir}/third-party-notices.json"',
    },
    "scripts/run-isolated-test.sh": {
        *RUNNER_LINES,
        RUNNER_START + ' "$TEST_BINARY" --exact "$TEST_NAME" --nocapture',
    },
    "scripts/run-isolated-with-net-admin-test.sh": {
        *RUNNER_LINES,
        RUNNER_START + ' /bin/sh -c "$READ_ONLY_PROBE" read-only-probe'
        ' "$TEST_BINARY" --exact "$TEST_NAME" --nocapture',
    },
}
# The `docker/*` actions in use, with the inputs they may take; None for any.
# An input left out here, such as `sbom`, `attests`, `build-args` or
# `build-contexts`, can name or pull another image.
REVIEWED_ACTIONS = {
    "docker/login-action": None,
    "docker/metadata-action": None,
    "docker/setup-buildx-action": {"driver-opts"},
    "docker/build-push-action": {
        "cache-from",
        "cache-to",
        "context",
        "labels",
        "load",
        "push",
        "tags",
    },
}


def list_rows(root: Path) -> list[list[str]]:
    file = root / LIST
    if not file.is_file():
        return []
    lines = file.read_text(encoding="utf-8").splitlines()
    return [words for line in lines if len(words := line.split("#", 1)[0].split()) == 4]


def list_problems(rows: list[list[str]]) -> Iterator[str]:
    """A name may have several digests, but each row must be its own copy."""
    digests, tags = set(), set()
    for name, _, tag, digest in rows:
        if (name, digest) in digests or (name, tag, digest[7:19]) in tags:
            yield f"{name} {tag} {digest} repeats a row or its copy tag; remove one"
        digests.add((name, digest))
        tags.add((name, tag, digest[7:19]))


def listed_images(rows: list[list[str]]) -> dict[str, dict[str, str]]:
    """The tag of each copied digest, by image name."""
    images: dict[str, dict[str, str]] = {}
    for name, _, tag, digest in rows:
        images.setdefault(name, {})[digest] = tag
    return images


def allowed(reference: str, images: dict[str, dict[str, str]]) -> bool:
    if not reference.startswith(ALLOWED_SOURCES[0]):
        return False
    match = PINNED.fullmatch(reference.removeprefix(ALLOWED_SOURCES[0]))
    if match is None:
        return False
    tag = images.get(match["name"], {}).get(match["digest"])
    return tag is not None and match["tag"] in {None, tag}


def without_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def reference_problems(text: str, images: dict) -> Iterator[str]:
    """Every mention of a copy, also outside a command, must be a listed one."""
    for reference in REFERENCE.findall(without_comments(text)):
        if not allowed(reference, images):
            yield f"not a listed copy: {reference}{ADD_IMAGE}"


def shell_problems(text: str, path: str) -> Iterator[str]:
    # A comment's backslash does not continue it, so comments go first.
    for line in without_comments(text).replace("\\\n", " ").splitlines():
        line = " ".join(line.split())
        if DOCKER_WORD.search(line) and line not in REVIEWED_LINES.get(path, set()):
            yield f"docker command that is not reviewed: {line}{ADD_LINE}"


def dockerfile_problems(text: str, images: dict) -> Iterator[str]:
    stages: set[str] = set()
    for line in text.splitlines():
        directive = re.match(r"\s*#\s*syntax\s*=\s*(\S+)", line, re.I)
        if directive and not allowed(directive.group(1), images):
            yield f"syntax frontend from an unlisted source: {directive.group(1)}{ADD_IMAGE}"
    # Docker drops comment lines before it joins continued ones.
    for line in re.sub(r"\\[ \t]*\n", " ", without_comments(text)).splitlines():
        words = line.split()
        if words and words[0].upper() == "ONBUILD":
            words = words[1:]
        if not words:
            continue
        instruction = words[0].upper()
        stage = None
        sources: list[str] = []
        if instruction == "FROM":
            arguments = [word for word in words[1:] if not word.startswith("--")]
            sources = arguments[:1] or [""]
            if len(arguments) == 3 and arguments[1].upper() == "AS":
                stage = arguments[2].lower()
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
            if not (allowed(source, images) or source.lower() in stages):
                yield f"{instruction} takes an unlisted image: {source}{ADD_IMAGE}"
        if stage:
            stages.add(stage)


def action_problems(step: dict, images: dict) -> Iterator[str]:
    """Problems of a `docker/*` action used by a step or as a reusable workflow."""
    name = str(step.get("uses", "")).partition("@")[0].lower()
    if not name.startswith("docker/"):
        return
    if name not in REVIEWED_ACTIONS:
        yield f"docker action that is not reviewed: {name}{ADD_ACTION}"
        return
    options = step.get("with") or {}
    inputs = REVIEWED_ACTIONS[name]
    if inputs is not None and set(options) - inputs:
        yield f"{name} input that is not reviewed: {sorted(set(options) - inputs)}{ADD_ACTION}"
    elif name == "docker/build-push-action" and options.get("context") != ".":
        yield f"{name} must build the checked-out tree{EXTEND}"
    elif name == "docker/setup-buildx-action":
        builders = [
            option.strip()[6:]
            for option in re.split(r"[\n,]", str(options.get("driver-opts", "")))
            if option.strip().startswith("image=")
        ]
        if len(builders) != 1 or not allowed(builders[0], images):
            yield f"setup-buildx needs a builder image from a listed source: {builders}{ADD_IMAGE}"


def step_problems(step: dict, path: str, images: dict) -> Iterator[str]:
    uses = str(step.get("uses", ""))
    if uses.startswith("docker://") and not allowed(uses.removeprefix("docker://"), images):
        yield f"Docker action from an unlisted source: {uses}{ADD_IMAGE}"
    yield from action_problems(step, images)
    if "run" in step:
        yield from shell_problems(str(step["run"]), path)


def container_image(value: object) -> str:
    return str(value.get("image", "") if isinstance(value, dict) else value)


def workflow_problems(document: object, path: str, images: dict) -> Iterator[str]:
    """Problems of a workflow or of a composite or Docker action."""
    if not isinstance(document, dict):
        yield "is not a YAML mapping"
        return
    for job in (document.get("jobs") or {}).values():
        containers = list((job.get("services") or {}).values())
        if "container" in job:
            containers.append(job["container"])
        for container in containers:
            if not allowed(container_image(container), images):
                yield f"job container from an unlisted source: {container_image(container)}{ADD_IMAGE}"
        yield from action_problems(job, images)
        for step in job.get("steps") or []:
            yield from step_problems(step, path, images)
    runs = document.get("runs") or {}
    image = str(runs.get("image", ""))
    if image.startswith("docker://") and not allowed(image.removeprefix("docker://"), images):
        yield f"Docker action from an unlisted source: {image}{ADD_IMAGE}"
    for step in runs.get("steps") or []:
        yield from step_problems(step, path, images)


def is_compose(name: str, document: object) -> bool:
    """A compose file by its name, or by services that name or build an image."""
    if name.startswith(("docker-compose", "compose")):
        return True
    services = document.get("services") if isinstance(document, dict) else None
    return isinstance(services, dict) and any(
        isinstance(service, dict) and ("image" in service or "build" in service)
        for service in services.values()
    )


def compose_problems(document: object, images: dict) -> Iterator[str]:
    services = document.get("services") if isinstance(document, dict) else None
    for service in services.values() if isinstance(services, dict) else []:
        if not isinstance(service, dict):
            continue
        build = service.get("build")
        if "image" in service and not allowed(str(service["image"]), images):
            yield f"compose image from an unlisted source: {service['image']}{ADD_IMAGE}"
        if isinstance(build, dict):
            if "dockerfile_inline" in build:
                yield from dockerfile_problems(str(build["dockerfile_inline"]), images)
            if "additional_contexts" in build:
                yield f"additional_contexts can replace a base image and is not reviewed{EXTEND}"


def file_problems(file: Path, path: str, images: dict) -> Iterator[str]:
    name = file.name.lower()
    yaml_file = file.suffix in {".yml", ".yaml"}
    is_action = name in {"action.yml", "action.yaml"}
    is_workflow = yaml_file and path.startswith(".github/workflows/")
    is_dockerfile = "dockerfile" in name or "containerfile" in name
    is_shell = (
        file.suffix in {".sh", ".bash", ".ps1", ".mk"}
        or name in {"makefile", "gnumakefile", "justfile"}
        or path.startswith(".githooks/")
    )
    if not (is_shell or yaml_file or is_dockerfile or file.suffix == ".nix"):
        with file.open("rb") as stream:
            first = stream.readline(200).decode("utf-8", "replace")
        is_shell = SHELL_SHEBANG.match(first) is not None
        if not is_shell:
            return
    text = file.read_text(encoding="utf-8")
    found: list[str] = []
    if is_dockerfile:
        found = list(dockerfile_problems(text, images))
    elif is_shell:
        found = list(shell_problems(text, path))
    elif file.suffix == ".nix":
        found = [
            f"{form} is not a reviewed image source{EXTEND}"
            for form in ("dockerTools.pullImage", "oci-containers")
            if form in without_comments(text)
        ]
    elif is_action or is_workflow:
        try:
            document = yaml.safe_load(text)
        except yaml.YAMLError:
            yield "cannot be read as YAML; fix its syntax"
            return
        found = list(workflow_problems(document, path, images))
    else:
        try:
            documents = list(yaml.safe_load_all(text))
        except yaml.YAMLError:
            # Templates are not YAML; only one that declares services matters.
            if re.search(r"^\s*services:", text, re.M):
                yield f"declares services but cannot be read as YAML{EXTEND}"
            return
        if not any(is_compose(name, document) for document in documents):
            return
        for document in documents:
            found.extend(compose_problems(document, images))
    yield from found or reference_problems(text, images)


def problems(root: Path) -> list[str]:
    rows = list_rows(root)
    images = listed_images(rows)
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True
    )
    found = [f"{LIST}: {problem}" for problem in list_problems(rows)]
    for path in sorted(filter(None, listing.stdout.decode("utf-8").split("\0"))):
        file = root / path
        if file.is_file():
            found.extend(f"{path}: {problem}" for problem in file_problems(file, path, images))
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
