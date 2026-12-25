#!/usr/bin/env python3
"""Enforce the repository contract for delegated isolated test runners."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
from pathlib import Path


def require(text: str, fragment: str, source: Path) -> None:
    if fragment not in text:
        raise SystemExit(f"{source}: missing required policy fragment: {fragment}")


# Every isolated test runner, pinned to the SHA-256 of its exact content.
# Shell cannot be checked by matching its text, so a runner may change only
# together with its pin here: one reviewed change to both files. The
# structural checks below still hold over the pinned text, so a pin cannot be
# moved to a runner that drops them.
RUNNER_DIGESTS = {
    "run-isolated-test.sh": "2ad111c40bd8e0df0096e39c6e1718c409a8ee4abb7e3c5b51d0d5961617ed54",
    "run-isolated-with-net-admin-test.sh": "6bc953b4c5af3ef659b46fe5a0e9eac0ef4e9db048c3215d7d7d62d193c5aedf",
}
# Owner decision 2026-11-09 (#911): the one runner that may add capabilities,
# exactly these, for the Local namespace adapter tests that own it.
NET_ADMIN_RUNNER = "run-isolated-with-net-admin-test.sh"
CAPABILITIES = {NET_ADMIN_RUNNER: ["NET_ADMIN", "SYS_ADMIN"]}
# Every runner keeps no-new-privileges; only the NET_ADMIN runner may also
# drop AppArmor, and only behind the guard that admits the namespace-pinning
# tests (owner decision 2026-11-09, #911; NET_ADMIN_GUARDS).
SECURITY_OPTIONS = {NET_ADMIN_RUNNER: ["no-new-privileges", "apparmor=unconfined"]}
NET_ADMIN_OWNER_ROOT = "apps/pos-sandboxd/src/namespace_network/"
# ADR-135 §4 (#1422; owner decision 2026-11-16 on #1400): the Air-Gapped test
# shape. It is not a Docker runner: it runs a test in a new user and network
# namespace holding only `lo`, with empty capability sets, no_new_privs and
# the pinned seccomp helper, and only where the host blocks unprivileged user
# namespaces under `sudo -n -E unshare --net` with setpriv back to the
# invoking user. It and its helper are pinned like the Docker runners, and
# only the owners listed below may use it.
NAMESPACE_RUNNER = "air-gapped-namespace.sh"
NAMESPACE_HELPER = "air_gapped_seccomp_exec.py"
NAMESPACE_DIGESTS = {
    NAMESPACE_RUNNER: "3c775924c0e1a8cc17eca4f15921a5339f00ea5b4547f3f601e6d345703c65fa",
    NAMESPACE_HELPER: "5ac85eff890ffc95977879725d9104e78b997f658f889810d13d67a19dc0890d",
}
# The owner accepted this class on 2026-11-16 (#1400, #1422) with these owners, and the two
# in-crate test sources #1423 needs for the Air-Gapped bind and serve tests.
NAMESPACE_OWNER_ROOTS = (
    "apps/piglor-gateway/tests/",
    "apps/pos-gateway-conformance-adapter/tests/",
    "apps/piglor-gateway/src/mode_profile/tests.rs",
    "apps/piglor-gateway/src/main.rs",
    # Added separately, outside the acceptance above: compares one sealed
    # counterfactual plan between a Local and an Air-Gapped host.
    "apps/pos-experiment/tests/counterfactual_society_cascade.rs",
)
NAMESPACE_SUDO = "exec sudo -n -E unshare --net"
# The two capability shapes: none, or exactly CAP_NET_ADMIN for --hold-network-capability.
NAMESPACE_CAPABILITIES = (
    "CAPABILITIES=(--bounding-set=-all --inh-caps=-all --ambient-caps=-all)\n"
    "if [[ ${1:-} == --hold-network-capability ]]; then\n"
    "  shift\n"
    "  CAPABILITIES=(--bounding-set=-all,+net_admin --inh-caps=-all,+net_admin"
    " --ambient-caps=-all,+net_admin)\n"
    "fi\n"
    "readonly CAPABILITIES\n"
)
# The one other mention of sudo: the check that it exists before the fallback.
NAMESPACE_SUDO_GUARD = (
    "command -v sudo >/dev/null || {\n"
    '  echo "air-gapped-namespace.sh: unprivileged user namespaces are blocked and sudo is absent"'
    " >&2\n"
    "  exit 2\n"
    "}\n"
)
NAMESPACE_FRAGMENTS = (
    "if unshare --user --map-root-user --net sh -c 'ip link set lo up' 2>/dev/null; then",
    "exec unshare --user --map-root-user --net",
    NAMESPACE_SUDO,
    'setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups "${DROP[@]}"',
    # Every capability is dropped, or, with --hold-network-capability (owner decision 2026-11-17,
    # #1423), every capability but CAP_NET_ADMIN.
    NAMESPACE_CAPABILITIES,
    'readonly DROP=(--no-new-privs "${CAPABILITIES[@]}")',
    "readonly LOOPBACK_UP='ip link set lo up && exec \"$@\"'",
    'readonly HELPER=$(realpath -- "$(dirname -- "$0")/air_gapped_seccomp_exec.py")',
    'python3 "$HELPER" "$@"',
)
# Where Rust sources live; every one is scanned for runner references.
RUST_ROOTS = ("apps", "crates", "fuzz", "plugins", "scripts")
# A Rust test self-locates a runner through exactly this literal. Owner discovery
# follows only it, for the Docker runners and the namespace runner alike; the
# runners' content is protected by their pins whatever names them.
RUNNER_REFERENCE = re.compile(r'\.join\("\.\./\.\./scripts/([^"\n]+)"\)')
# Comments, then string literals (raw, plain, byte) and char literals, in the
# order a Rust lexer meets them, so a quote inside one never starts another.
RUST_TOKEN = re.compile(
    r"//[^\n]*"
    r"|/\*(?:[^*]|\*(?!/))*\*/"
    r'|(?<![A-Za-z0-9_])b?r(?P<hashes>#*)"(?P<raw>.*?)"(?P=hashes)'
    r'|(?<![A-Za-z0-9_])b?"(?P<text>(?:[^"\\]|\\.)*)"'
    r"|(?<![A-Za-z0-9_])b?'(?P<char>[^'\\\n]|\\[^'\n]{1,10})'",
    re.S,
)
# The distinctive pieces of a runner name, as they read once every string and
# char literal of a source is joined in order and stripped of all but letters
# and digits. This is a best-effort lint against accidental references, such
# as a runner named through concat! or char by char; code that sets out to
# evade it can (format!("run-{}-test.sh", "isolated") reorders the pieces).
# The enforcement is the runner's own guards on its test harness and test
# names.
ISOLATED_FRAGMENT = "runisolated"
NET_ADMIN_FRAGMENT = "netadmin"
# The guards that run before Docker: only a pos-sandboxd test harness under
# target/, never the daemon, only the named privileged tests, no comma in a
# bind source, and a read-only worktree bind checked inside the container.
NET_ADMIN_GUARDS = (
    "readonly TEST_DIRECTORY=$(dirname -- \"$TEST_BINARY\")",
    "readonly TEST_RELATIVE=${TEST_BINARY#\"$REPOSITORY_ROOT\"/}",
    "readonly TEST_TARGET='^target/([A-Za-z0-9_-]+/){1,2}deps/pos_sandboxd-[0-9a-f]{16}$'",
    "if [[ ! $TEST_RELATIVE =~ $TEST_TARGET || ! -f $TEST_BINARY || ! -x $TEST_BINARY ||\n"
    "  $TEST_BINARY -ef $TEST_DIRECTORY/../pos-sandboxd ]]; then\n"
    '  echo "only the pos-sandboxd library test harness may use this runner" >&2\n'
    "  exit 2\n"
    "fi",
    "readonly TEST_PATTERN='^namespace_network::(netlink|control|attempt_network)::tests::privileged::[a-z0-9_]+$'",
    "if [[ ! $TEST_NAME =~ $TEST_PATTERN ]]; then\n"
    '  echo "only the #911 namespace adapter tests may use this runner" >&2\n'
    "  exit 2\n"
    "fi",
    "if [[ $REPOSITORY_ROOT == *,* ]]; then",
    "  if [[ $profile_directory == *,* ]]; then",
    "readonly UNCONFINED_PATTERN='^namespace_network::(control|attempt_network)::tests::privileged::[a-z0-9_]+$'\n"
    "if [[ $TEST_NAME =~ $UNCONFINED_PATTERN ]]; then\n"
    "  docker_arguments+=(--security-opt apparmor=unconfined)\n"
    "fi",
    "readonly READ_ONLY_PROBE='if [ -w \"$1\" ]; then echo \"the test binary bind is writable\" >&2; "
    'exit 1; fi; "$@"; status=$?; if [ -w "$1" ]; then '
    'echo "the test binary bind became writable" >&2; exit 1; fi; exit "$status"\'',
    '/bin/sh -c "$READ_ONLY_PROBE" read-only-probe \\\n'
    '  "$TEST_BINARY" --exact "$TEST_NAME" --nocapture',
    "--workdir /tmp",
)
# bash -p reads no BASH_ENV or ENV file and imports no shell functions.
RUNNER_SHEBANG = "#!/bin/bash -p\n"
# Before anything else runs, a fixed PATH, and Docker only under exactly the
# environment `env -i` names: the caller's environment picks no program,
# Docker daemon, context or configuration.
RUNNER_ENVIRONMENT = (
    "set -euo pipefail\n"
    "readonly RUNNER_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
    "export PATH=$RUNNER_PATH\n"
)
# The daemon is the system socket, or a unix socket at an absolute path the
# runner's own override names; DOCKER_HOST, DOCKER_CONTEXT and DOCKER_CONFIG
# never reach Docker.
RUNNER_DOCKER_SOCKET = (
    "readonly DOCKER_SOCKET=${PIGLOR_ISOLATED_DOCKER_HOST:-unix:///var/run/docker.sock}\n"
    "if [[ ! $DOCKER_SOCKET =~ ^unix:///[A-Za-z0-9._/-]+$ || $DOCKER_SOCKET == *..* ]]; then\n"
    '  echo "PIGLOR_ISOLATED_DOCKER_HOST must be unix:// and an absolute socket path" >&2\n'
    "  exit 2\n"
    "fi\n"
)
RUNNER_DOCKER = (
    'env -i "PATH=$RUNNER_PATH" HOME=/nonexistent "DOCKER_HOST=$DOCKER_SOCKET" \\\n'
    '  docker run --pull never "${docker_arguments[@]}" "$ISOLATION_IMAGE"'
)
# What the container sees of the host: the worktree read-only, or for the
# NET_ADMIN runner, whose test may remount, only the test binary read-only.
HOST_BIND_SOURCES = {NET_ADMIN_RUNNER: "$TEST_BINARY"}
WORKTREE_SOURCE = "$REPOSITORY_ROOT"
# The one image every runner runs: ubuntu 24.04 by digest, from Amazon ECR
# Public with mirror.gcr.io as the fallback. Docker Hub is not a source. Both
# runners hold these exact lines, so neither can drift from the other.
ISOLATION_IMAGE_DEFINITION = (
    "readonly ISOLATION_DIGEST=sha256:224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254\n"
    "readonly ISOLATION_IMAGES=(\n"
    '  "public.ecr.aws/docker/library/ubuntu@$ISOLATION_DIGEST"\n'
    '  "mirror.gcr.io/library/ubuntu@$ISOLATION_DIGEST"\n'
    ")\n"
)
# Finds the image under either name, or pulls it from each registry in turn,
# and leaves the reference it used in ISOLATION_IMAGE.
PULL_FUNCTION = (
    'pull_isolation_image() {\n'
    '  local docker=(\n'
    '    env --ignore-environment PATH="$RUNNER_PATH" HOME=/nonexistent\n'
    '    DOCKER_HOST="$DOCKER_SOCKET" docker\n'
    '  )\n'
    '  local attempt image status\n'
    '  local began\n'
    '  began=$(date +%s)\n'
    '  exec 9<"${BASH_SOURCE[0]}"\n'
    '  if ! flock -w "$PULL_LOCK_SECONDS" 9; then\n'
    '    prepull_failed "$began" "the image pull lock wait outlived its ${PULL_LOCK_SECONDS}s bound"\n'
    '  fi\n'
    '  # Docker finds an image only under a name it was pulled by, so the run uses\n'
    '  # the reference that is found or pulled here.\n'
    '  for image in "${ISOLATION_IMAGES[@]}"; do\n'
    '    if timeout --kill-after=2s 10s "${docker[@]}" image inspect "$image" >/dev/null 2>&1; then\n'
    '      ISOLATION_IMAGE=$image\n'
    '      return 0\n'
    '    else\n'
    '      status=$?\n'
    '      if ((status == 124 || status == 137)); then\n'
    '        prepull_failed "$began" "image inspect outlived its 10s bound"\n'
    '      fi\n'
    '    fi\n'
    '  done\n'
    '  for ((attempt = 0; attempt < PULL_ATTEMPTS; attempt++)); do\n'
    '    image=${ISOLATION_IMAGES[attempt % ${#ISOLATION_IMAGES[@]}]}\n'
    '    if timeout --kill-after=5s "$PULL_SECONDS" "${docker[@]}" pull --quiet "$image" >&2; then\n'
    '      ISOLATION_IMAGE=$image\n'
    '      echo "isolated runner: pulled $image" >&2\n'
    '      return 0\n'
    '    fi\n'
    '    echo "isolated runner: the pull of $image was refused" >&2\n'
    '    if ((attempt + 1 < PULL_ATTEMPTS)); then\n'
    '      sleep 5\n'
    '    fi\n'
    '  done\n'
    '  prepull_failed "$began" "the image pull failed in all $PULL_ATTEMPTS attempts of $PULL_SECONDS"\n'
    '}\n'
)
# What every runner keeps: a bounded, networkless, read-only container that
# drops every capability and sees the host read-only.
# Inspect reads the container's State before it is removed; info, the likeliest
# call to hang, comes last.
NEW_DIAGNOSTIC_ORDER = (
    '    "${docker[@]}" inspect "$CONTAINER_NAME"\n'
    '    "${docker[@]}" rm -f "$CONTAINER_NAME"\n'
    '    "${docker[@]}" ps -a\n'
    '    "${docker[@]}" events --since "$1" --until "$2"\n'
    '    "${docker[@]}" info\n'
)
# The image is pulled, under its own bounds, before the Docker bound starts.
PREPULL_BEFORE_DOCKER_BOUND = "pull_isolation_image\nexec 9<&-\n\nstarted=$(date +%s)\n"
PREPULL_FAILED = (
    "prepull_failed() {\n"
    '  docker_diagnostics "$1" "$(date +%s)" "$2"\n'
    "  exit 1\n"
    "}\n"
)
# In order: the pull function runs, releases its lock, and only then does the
# Docker bound start and the one `docker run` follow.
PREPULL_ORDER = (
    "\npull_isolation_image\n",
    "\nexec 9<&-\n",
    "\nstarted=$(date +%s)\n",
    "\n  docker run ",
)
RUNNER_FRAGMENTS = (
    RUNNER_ENVIRONMENT,
    RUNNER_DOCKER_SOCKET,
    RUNNER_DOCKER,
    "[[ $# -ne 2 ]]",
    "readonly TEST_SECONDS=30s",
    "readonly DOCKER_SECONDS=90s",
    "readonly PULL_SECONDS=300s",
    "readonly PULL_ATTEMPTS=3",
    "readonly PULL_LOCK_SECONDS=1000",
    ISOLATION_IMAGE_DEFINITION,
    PULL_FUNCTION,
    PREPULL_BEFORE_DOCKER_BOUND,
    PREPULL_FAILED,
    'timeout --signal=TERM --kill-after=5s "$DOCKER_SECONDS" \\\n  env -i',
    'timeout --preserve-status --signal=TERM --kill-after=5s "$TEST_SECONDS"',
    '--name "$CONTAINER_NAME"',
    "timeout --kill-after=2s 10s docker",
    NEW_DIAGNOSTIC_ORDER,
    "docker run",
    "--network none",
    "--read-only",
    "--cap-drop ALL",
    "--security-opt no-new-privileges",
    "--pids-limit 256",
    "--memory 2g",
    "--memory-swap 2g",
    "--ulimit fsize=268435456:268435456",
    "--tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=512m",
    "--tmpfs /var/lib:rw,nosuid,nodev,mode=0755,size=64m",
    "--tmpfs /run:rw,nosuid,nodev,mode=0755,size=64m",
    '"$REPOSITORY_ROOT"/target/*',
    'mktemp "$profile_directory/isolated-profile.XXXXXX.profraw"',
    'chmod 0666 "$profile_output"',
    "LLVM_PROFILE_FILE=/pigloros-profile.profraw",
    "source=$profile_output,target=/pigloros-profile.profraw",
    'chmod 0600 "$profile_output"',
    "[[ -n $profile_output && ! -s $profile_output ]]",
    '"$TEST_BINARY" --exact "$TEST_NAME" --nocapture',
    "for variable in ASAN_OPTIONS LSAN_OPTIONS; do",
)


def check_runner(runner_path: Path) -> None:
    """Fail unless the runner is exactly its pinned content, and that content
    keeps every structural guarantee."""
    pinned = RUNNER_DIGESTS.get(runner_path.name)
    if pinned is None:
        raise SystemExit(f"{runner_path}: isolated test runner has no pinned digest")
    # Open the runner itself, never what a symlink names, and only as a
    # regular file.
    try:
        descriptor = os.open(runner_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise SystemExit(f"{runner_path}: isolated test runner must be a regular file: {error}")
    with os.fdopen(descriptor, "rb") as runner_file:
        status = os.fstat(runner_file.fileno())
        if not stat.S_ISREG(status.st_mode):
            raise SystemExit(f"{runner_path}: isolated test runner must be a regular file")
        content = runner_file.read()
    if hashlib.sha256(content).hexdigest() != pinned:
        raise SystemExit(
            f"{runner_path}: differs from its pinned content; review the change and "
            "update RUNNER_DIGESTS in the same commit"
        )
    if not status.st_mode & stat.S_IXUSR:
        raise SystemExit(f"{runner_path}: isolated test runner must be executable")
    runner = content.decode("utf-8")
    if not runner.startswith(RUNNER_SHEBANG):
        raise SystemExit(f"{runner_path}: isolated test runner must start with {RUNNER_SHEBANG!r}")
    if runner.count("docker run") != 1 or runner.count("env -i") != 1:
        raise SystemExit(f"{runner_path}: Docker must run exactly once, under env -i")
    if re.search(r"\bsudo\b", runner) or "--privileged" in runner:
        raise SystemExit(f"{runner_path}: ambient sudo and privileged containers are forbidden")
    if re.search(r"(?m)(?:^[ \t]*|[;&|][ \t]*)rm[ \t]+-[^\n]*r", runner):
        raise SystemExit(f"{runner_path}: recursive host-path deletion is forbidden")
    reviewed = ISOLATION_IMAGE_DEFINITION + PULL_FUNCTION + RUNNER_DOCKER
    if runner.count("ISOLATION_") != reviewed.count("ISOLATION_"):
        raise SystemExit(f"{runner_path}: uses the isolation image outside its reviewed lines")
    for fragment in RUNNER_FRAGMENTS:
        require(runner, fragment, runner_path)
    positions = [runner.find(fragment) for fragment in PREPULL_ORDER]
    if -1 in positions or positions != sorted(set(positions)):
        raise SystemExit(f"{runner_path}: the image must be pulled before the Docker bound starts")
    source = HOST_BIND_SOURCES.get(runner_path.name, WORKTREE_SOURCE)
    require(runner, f'--mount "type=bind,source={source},target={source},readonly"', runner_path)
    sources = re.findall(r"source=([^,\s\"]*)", runner)
    if sources != [source, "$profile_output"]:
        raise SystemExit(f"{runner_path}: binds host paths other than its own: {sources}")
    added = re.findall(r"--cap-add[ =]+(\S+)", runner)
    if added != CAPABILITIES.get(runner_path.name, []):
        raise SystemExit(f"{runner_path}: adds capabilities other than its own: {added}")
    options = re.findall(r"--security-opt[ =]+([^\s)]+)", runner)
    if options != SECURITY_OPTIONS.get(runner_path.name, ["no-new-privileges"]):
        raise SystemExit(f"{runner_path}: security options other than its own: {options}")
    if runner_path.name == NET_ADMIN_RUNNER:
        for fragment in NET_ADMIN_GUARDS:
            require(runner, fragment, runner_path)


def pinned_content(path: Path, pinned: str) -> str:
    """The text of the regular file `path`, which must be exactly `pinned`."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise SystemExit(f"{path}: the Air-Gapped test shape must be a regular file: {error}")
    with os.fdopen(descriptor, "rb") as handle:
        status = os.fstat(handle.fileno())
        content = handle.read()
    if not stat.S_ISREG(status.st_mode) or not status.st_mode & stat.S_IXUSR:
        raise SystemExit(f"{path}: the Air-Gapped test shape must be an executable regular file")
    if hashlib.sha256(content).hexdigest() != pinned:
        raise SystemExit(
            f"{path}: differs from its pinned content; review the change and update "
            "NAMESPACE_DIGESTS in the same commit"
        )
    return content.decode("utf-8")


def check_namespace_runner(scripts: Path) -> None:
    """Fail unless the Air-Gapped test shape and its helper are exactly their pinned
    content, and the runner keeps every structural guarantee."""
    pinned_content(scripts / NAMESPACE_HELPER, NAMESPACE_DIGESTS[NAMESPACE_HELPER])
    runner_path = scripts / NAMESPACE_RUNNER
    runner = pinned_content(runner_path, NAMESPACE_DIGESTS[NAMESPACE_RUNNER])
    if not runner.startswith(RUNNER_SHEBANG + "#") or RUNNER_ENVIRONMENT not in runner:
        raise SystemExit(f"{runner_path}: must start with {RUNNER_SHEBANG!r} and a fixed PATH")
    require(runner, NAMESPACE_SUDO_GUARD, runner_path)
    code = "\n".join(
        line
        for line in runner.replace(NAMESPACE_SUDO_GUARD, "").splitlines()
        if not line.lstrip().startswith("#")
    )
    if len(re.findall(r"\bsudo\b", code)) != 1 or code.count(NAMESPACE_SUDO) != 1:
        raise SystemExit(f"{runner_path}: sudo is allowed only as its one namespace fallback")
    if "docker" in code or "--privileged" in code or "--cap-add" in code:
        raise SystemExit(f"{runner_path}: must not start a container or add capabilities")
    if re.search(r"(?m)(?:^[ \t]*|[;&|][ \t]*)rm[ \t]+-[^\n]*r", runner):
        raise SystemExit(f"{runner_path}: recursive host-path deletion is forbidden")
    for fragment in NAMESPACE_FRAGMENTS:
        require(runner, fragment, runner_path)
    # CAP_NET_ADMIN is the only capability ever raised, the capability sets are chosen once,
    # and the fallback switches back to exactly the invoking user.
    raised = re.findall(r"[+]([a-z_]+)", code)
    if set(raised) != {"net_admin"} or code.count("CAPABILITIES=(") != 2:
        raise SystemExit(f"{runner_path}: raises a capability other than CAP_NET_ADMIN")
    if code.count("--reuid") != 1 or code.count("--regid") != 1 or "keep-caps" in code:
        raise SystemExit(f"{runner_path}: the fallback must switch back to the invoking user")
    # Both shapes, the user namespace and the sudo fallback, bring `lo` up, drop the
    # capabilities and run the program under the helper.
    for fragment in ('sh -c "$LOOPBACK_UP" sh', '"${DROP[@]}"', 'python3 "$HELPER" "$@"'):
        if code.count(fragment) != 2:
            raise SystemExit(f"{runner_path}: both namespace shapes must use {fragment}")


def literal_text(text: str) -> str:
    """Every string and char literal of a Rust source joined in order,
    lowercased and stripped of all but letters and digits."""
    joined = "".join(
        (token.group("raw") or "") + (token.group("text") or "") + (token.group("char") or "")
        for token in RUST_TOKEN.finditer(text)
    )
    return re.sub(r"[^a-z0-9]", "", joined.lower())


def check_runner_references(
    root: Path, source: Path, text: str, references: list[str], runner_names: set[str]
) -> None:
    """Fail unless every runner `source` names is a discovered one, named by
    the one literal form the checker follows, and only the Local namespace
    adapter names anything of the NET_ADMIN runner."""
    for reference in references:
        if reference == NAMESPACE_RUNNER:
            if not source.relative_to(root).as_posix().startswith(NAMESPACE_OWNER_ROOTS):
                raise SystemExit(f"{source}: only the Air-Gapped tests may own {NAMESPACE_RUNNER}")
        elif reference not in runner_names:
            raise SystemExit(
                f"{source}: delegated test runner is not a discovered isolated runner: {reference}"
            )
    literals = literal_text(text)
    docker_references = [reference for reference in references if reference != NAMESPACE_RUNNER]
    if literals.count(ISOLATED_FRAGMENT) != len(docker_references):
        raise SystemExit(
            f"{source}: names an isolated test runner other than through "
            '.join("../../scripts/<runner>")'
        )
    if NET_ADMIN_FRAGMENT in literals and not source.relative_to(root).as_posix().startswith(
        NET_ADMIN_OWNER_ROOT
    ):
        raise SystemExit(f"{source}: only the Local namespace adapter may own {NET_ADMIN_RUNNER}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    root = args.root.resolve()
    workflow_path = root / ".github/workflows/ci.yml"
    mutation_path = root / ".github/workflows/mutation.yml"
    workflow = workflow_path.read_text(encoding="utf-8")
    mutation_workflow = mutation_path.read_text(encoding="utf-8")

    for fragment in (
        "python scripts/check_isolated_test_runner_policy.py",
        "python scripts/test_check_isolated_test_runner_policy.py",
        'cargo nextest run "${packages[@]}" --all-features --locked',
        "--run-ignored all --no-fail-fast",
        '--partition "slice:${SHARD}/3"',
        "assert-no-ignored-in-test-summary.sh --partitioned=3",
        'cargo test "${packages[@]}" --all-features --locked --doc -- --include-ignored',
        "cargo llvm-cov nextest --workspace --all-features --locked",
        "--user-config-file none --ignore-default-filter",
        "name: cargo test with ASan",
        "uses: ./.github/workflows/mutation.yml",
    ):
        require(workflow, fragment, workflow_path)
    require(mutation_workflow, "cargo mutants", mutation_path)

    runners = sorted((root / "scripts").glob("run-isolated*-test.sh"))
    if not runners:
        raise SystemExit("no delegated isolated test runners were discovered")
    rust_sources = {
        source: source.read_text(encoding="utf-8")
        for top in RUST_ROOTS
        for source in sorted((root / top).glob("**/*.rs"))
    }
    runner_names = {runner.name for runner in runners}
    references = {}
    for source, text in rust_sources.items():
        references[source] = RUNNER_REFERENCE.findall(text)
        check_runner_references(root, source, text, references[source], runner_names)

    check_namespace_runner(root / "scripts")
    namespace_owners = [
        (source, text)
        for source, text in rust_sources.items()
        if NAMESPACE_RUNNER in references[source]
    ]
    if not namespace_owners:
        raise SystemExit(f"{NAMESPACE_RUNNER}: no Rust test self-locates this runner")
    for source, text in namespace_owners:
        require(text, 'env!("CARGO_MANIFEST_DIR")', source)
        require(text, '.arg(std::env::current_exe()?)', source)

    missing = set(RUNNER_DIGESTS) - runner_names
    if missing:
        raise SystemExit(f"pinned isolated test runners are missing: {sorted(missing)}")
    for runner_path in runners:
        check_runner(runner_path)
        owners = [
            (source, text)
            for source, text in rust_sources.items()
            if runner_path.name in references[source]
        ]
        if not owners:
            raise SystemExit(f"{runner_path}: no Rust test self-locates this runner")
        for source, text in owners:
            require(text, 'env!("CARGO_MANIFEST_DIR")', source)
            require(text, f'join("../../scripts/{runner_path.name}")', source)
            require(text, '.arg(std::env::current_exe()?)', source)
            if re.search(r"PIGLOROS_[A-Z0-9_]*RUNNER", text):
                raise SystemExit(f"{source}: isolated runner selection must not be optional")


if __name__ == "__main__":
    main()
