#!/bin/bash -p
# Owner decision 2026-11-09 (#911): run one pos-sandboxd library test of the
# Local attempt namespace adapter in a container that adds NET_ADMIN and
# SYS_ADMIN, so it can create network namespaces, veth pairs and nftables
# state. The container has no network, drops every other capability, keeps
# no-new-privileges and a read-only root, and sees only the test binary,
# read-only: not the worktree.
#
# The adapter's own tests (namespace_network::control and
# namespace_network::attempt_network) pin namespaces with
# bind mounts under /run/netns, which Docker's AppArmor profile refuses, so
# they alone also run unconfined by AppArmor.
#
# Neither capability can go: unshare(CLONE_NEWNET) and setns(2) into a
# network namespace need SYS_ADMIN, as does the bind mount that pins one,
# and the pinning tests need AppArmor off because Docker's profile denies
# mount(2) outright.
#
# This container is NOT a security boundary against hostile test code. With
# SYS_ADMIN, and AppArmor off for the pinning tests, a test can remount
# filesystems inside the container, and without a user namespace no mount
# flag is locked against that: hostile code could
# remount the binary's bind or /proc/sys writable and reach the host (a
# core_pattern or modprobe path, a cgroup v1 release_agent), then remount
# them read-only again before the final check. The trust boundary is code
# review of the namespace_network privileged tests, plus the CI runner
# itself: an ephemeral GitHub-hosted VM on which the job already runs the
# pull request's code as a user with passwordless root. What the runner adds
# only guards against accidents: it accepts only a pos-sandboxd test harness
# built under target/ and only the named privileged tests, shows the
# container the test binary and not the worktree, and fails if the binary's
# bind accepts writes before or after the test.
#
# bash -p reads no BASH_ENV or ENV file and imports no shell functions, so
# the caller's environment runs nothing here; the fixed PATH below chooses
# every program this runner starts, and Docker runs under exactly the
# environment named where it starts. Its daemon is the system socket, or
# the unix socket PIGLOR_ISOLATED_DOCKER_HOST names (rootless Docker);
# DOCKER_HOST, DOCKER_CONTEXT and DOCKER_CONFIG are ignored on purpose, so
# no Docker context or configuration can send the run to another daemon.
set -euo pipefail
readonly RUNNER_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH=$RUNNER_PATH

if [[ $# -ne 2 ]]; then
  echo "usage: $0 TEST_BINARY TEST_NAME" >&2
  exit 2
fi

readonly DOCKER_SOCKET=${PIGLOR_ISOLATED_DOCKER_HOST:-unix:///var/run/docker.sock}
if [[ ! $DOCKER_SOCKET =~ ^unix:///[A-Za-z0-9._/-]+$ || $DOCKER_SOCKET == *..* ]]; then
  echo "PIGLOR_ISOLATED_DOCKER_HOST must be unix:// and an absolute socket path" >&2
  exit 2
fi

# ubuntu 24.04. The digest alone says what runs, so either registry may serve
# it. Docker Hub is not a source: its limit on anonymous pulls fails whole runs.
readonly ISOLATION_DIGEST=sha256:224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254
readonly ISOLATION_IMAGES=(
  "public.ecr.aws/docker/library/ubuntu@$ISOLATION_DIGEST"
  "mirror.gcr.io/library/ubuntu@$ISOLATION_DIGEST"
)
# A container that outlives its test by a minute is a Docker fault, not a slow
# test, so Docker's create, start and remove get their own bound. The inner
# timeout keeps the test's own status so that 124 means the outer bound; a test
# that traps TERM and exits 0 after the limit therefore still passes.
readonly TEST_SECONDS=30s
readonly DOCKER_SECONDS=90s
# Fetching the pinned image is a network fault, not a Docker fault, so it has
# its own bounds and retries and happens before the Docker bound starts. The
# lock on this script file serialises concurrent runs of the same script, so
# one pulls and the rest find the image; its wait covers every pull attempt.
# The attempts take the registries in turn.
readonly PULL_SECONDS=300s
readonly PULL_ATTEMPTS=3
readonly PULL_LOCK_SECONDS=1000
readonly CONTAINER_NAME=pigloros-isolated-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || echo "$$-$RANDOM-$RANDOM")
readonly SCRIPT_DIRECTORY=$(realpath -- "$(dirname -- "$0")")
readonly REPOSITORY_ROOT=$(realpath -- "$SCRIPT_DIRECTORY/..")
readonly TEST_BINARY=$(realpath -- "$1")
readonly TEST_NAME=$2

case "$TEST_BINARY" in
  "$REPOSITORY_ROOT"/*) ;;
  *)
    echo "test binary must be inside the repository worktree" >&2
    exit 2
    ;;
esac

# Owner decision 2026-11-09 (#911): only the pos-sandboxd library tests of the
# Local attempt namespace adapter may run with NET_ADMIN and SYS_ADMIN, to
# create veth pairs and nftables state in network namespaces they create. The
# container keeps no network and drops every other capability.
readonly TEST_DIRECTORY=$(dirname -- "$TEST_BINARY")
readonly TEST_RELATIVE=${TEST_BINARY#"$REPOSITORY_ROOT"/}
# target/<profile>/deps, or target/<triple or llvm-cov-target>/<profile>/deps.
readonly TEST_TARGET='^target/([A-Za-z0-9_-]+/){1,2}deps/pos_sandboxd-[0-9a-f]{16}$'
if [[ ! $TEST_RELATIVE =~ $TEST_TARGET || ! -f $TEST_BINARY || ! -x $TEST_BINARY ||
  $TEST_BINARY -ef $TEST_DIRECTORY/../pos-sandboxd ]]; then
  echo "only the pos-sandboxd library test harness may use this runner" >&2
  exit 2
fi
readonly TEST_PATTERN='^namespace_network::(netlink|control|attempt_network)::tests::privileged::[a-z0-9_]+$'
if [[ ! $TEST_NAME =~ $TEST_PATTERN ]]; then
  echo "only the #911 namespace adapter tests may use this runner" >&2
  exit 2
fi
# A comma would end the bind mount's source and start another option.
if [[ $REPOSITORY_ROOT == *,* ]]; then
  echo "the repository path must not contain a comma" >&2
  exit 2
fi

docker_arguments=(
  --rm
  --name "$CONTAINER_NAME"
  --network none
  --read-only
  --cap-drop ALL
  --cap-add NET_ADMIN
  --cap-add SYS_ADMIN
  --security-opt no-new-privileges
  --pids-limit 256
  --memory 2g
  --memory-swap 2g
  --ulimit fsize=268435456:268435456
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=512m
  --tmpfs /var/lib:rw,nosuid,nodev,mode=0755,size=64m
  --tmpfs /run:rw,nosuid,nodev,mode=0755,size=64m
  --mount "type=bind,source=$TEST_BINARY,target=$TEST_BINARY,readonly"
  --workdir /tmp
  --env PIGLOROS_PRIVILEGED_COMPOSITION_TEST=1
)
profile_output=

# Owner decision 2026-11-09 (#911): only the tests that pin namespaces run
# without Docker's AppArmor profile.
readonly UNCONFINED_PATTERN='^namespace_network::(control|attempt_network)::tests::privileged::[a-z0-9_]+$'
if [[ $TEST_NAME =~ $UNCONFINED_PATTERN ]]; then
  docker_arguments+=(--security-opt apparmor=unconfined)
fi

for variable in ASAN_OPTIONS LSAN_OPTIONS; do
  if [[ -n ${!variable:-} ]]; then
    docker_arguments+=(--env "$variable=${!variable}")
  fi
done

if [[ -n ${LLVM_PROFILE_FILE:-} ]]; then
  profile_directory=$(realpath -- "$(dirname -- "$LLVM_PROFILE_FILE")")
  case "$profile_directory" in
    "$REPOSITORY_ROOT"/target/*) ;;
    *)
      echo "LLVM profile output must be inside the worktree target directory" >&2
      exit 2
      ;;
  esac
  if [[ $profile_directory == *,* ]]; then
    echo "the LLVM profile path must not contain a comma" >&2
    exit 2
  fi
  profile_output=$(mktemp "$profile_directory/isolated-profile.XXXXXX.profraw")
  chmod 0666 "$profile_output"
  docker_arguments+=(
    --env LLVM_PROFILE_FILE=/pigloros-profile.profraw
    --mount "type=bind,source=$profile_output,target=/pigloros-profile.profraw"
  )
fi

# access(2) reports a read-only filesystem even to root, so the test starts
# only while the binary's bind refuses writes, and passes only if it still
# does once the test ends.
readonly READ_ONLY_PROBE='if [ -w "$1" ]; then echo "the test binary bind is writable" >&2; exit 1; fi; "$@"; status=$?; if [ -w "$1" ]; then echo "the test binary bind became writable" >&2; exit 1; fi; exit "$status"'

docker_diagnostics() {
  local docker=(
    env --ignore-environment PATH="$RUNNER_PATH" HOME=/nonexistent
    DOCKER_HOST="$DOCKER_SOCKET" timeout --kill-after=2s 10s docker
  )
  {
    echo "isolated runner: $3 ($1 to $2, epoch seconds)"
    "${docker[@]}" inspect "$CONTAINER_NAME"
    "${docker[@]}" rm -f "$CONTAINER_NAME"
    "${docker[@]}" ps -a
    "${docker[@]}" events --since "$1" --until "$2"
    "${docker[@]}" info
    dmesg | tail -n 50
  } >&2 || true
}

prepull_failed() {
  docker_diagnostics "$1" "$(date +%s)" "$2"
  exit 1
}

pull_isolation_image() {
  local docker=(
    env --ignore-environment PATH="$RUNNER_PATH" HOME=/nonexistent
    DOCKER_HOST="$DOCKER_SOCKET" docker
  )
  local attempt image status
  local began
  began=$(date +%s)
  exec 9<"${BASH_SOURCE[0]}"
  if ! flock -w "$PULL_LOCK_SECONDS" 9; then
    prepull_failed "$began" "the image pull lock wait outlived its ${PULL_LOCK_SECONDS}s bound"
  fi
  # Docker finds an image only under a name it was pulled by, so the run uses
  # the reference that is found or pulled here.
  for image in "${ISOLATION_IMAGES[@]}"; do
    if timeout --kill-after=2s 10s "${docker[@]}" image inspect "$image" >/dev/null 2>&1; then
      ISOLATION_IMAGE=$image
      return 0
    else
      status=$?
      if ((status == 124 || status == 137)); then
        prepull_failed "$began" "image inspect outlived its 10s bound"
      fi
    fi
  done
  for ((attempt = 0; attempt < PULL_ATTEMPTS; attempt++)); do
    image=${ISOLATION_IMAGES[attempt % ${#ISOLATION_IMAGES[@]}]}
    if timeout --kill-after=5s "$PULL_SECONDS" "${docker[@]}" pull --quiet "$image" >&2; then
      ISOLATION_IMAGE=$image
      echo "isolated runner: pulled $image" >&2
      return 0
    fi
    echo "isolated runner: the pull of $image was refused" >&2
    if ((attempt + 1 < PULL_ATTEMPTS)); then
      sleep 5
    fi
  done
  prepull_failed "$began" "the image pull failed in all $PULL_ATTEMPTS attempts of $PULL_SECONDS"
}
pull_isolation_image
exec 9<&-

started=$(date +%s)
started_seconds=$SECONDS
set +e
timeout --signal=TERM --kill-after=5s "$DOCKER_SECONDS" \
  env -i "PATH=$RUNNER_PATH" HOME=/nonexistent "DOCKER_HOST=$DOCKER_SOCKET" \
  docker run --pull never "${docker_arguments[@]}" "$ISOLATION_IMAGE" \
  timeout --preserve-status --signal=TERM --kill-after=5s "$TEST_SECONDS" \
  /bin/sh -c "$READ_ONLY_PROBE" read-only-probe \
  "$TEST_BINARY" --exact "$TEST_NAME" --nocapture
status=$?
set -e
ended=$(date +%s)
elapsed=$((SECONDS - started_seconds))
if ((status == 124 || (status == 137 && elapsed >= ${DOCKER_SECONDS%s}))); then
  docker_diagnostics "$started" "$ended" "Docker outlived its ${DOCKER_SECONDS} bound"
elif [[ $status -eq 143 ]]; then
  echo "the test did not finish within $TEST_SECONDS" >&2
elif [[ $status -eq 137 ]]; then
  echo "the test was killed: it ignored TERM after $TEST_SECONDS, or hit the memory limit" >&2
fi

if [[ -n $profile_output ]]; then
  chmod 0600 "$profile_output"
fi
if [[ $status -ne 0 ]]; then
  exit "$status"
fi
if [[ -n $profile_output && ! -s $profile_output ]]; then
  echo "isolated coverage process did not create a profile" >&2
  exit 1
fi
