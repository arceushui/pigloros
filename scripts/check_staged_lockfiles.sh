#!/usr/bin/env bash
# Fail if Cargo would change a staged lockfile. Each argument is a workspace
# directory: "" for the root, "fuzz/" for the fuzz workspace. The pre-commit
# hook and CI both run this; in CI the index is the checked-out commit.
set -euo pipefail

staged_tree=$(mktemp -d)
trap 'rm -rf "$staged_tree"' EXIT
git checkout-index --prefix="$staged_tree/" -a

# Cargo resolves from the staged lock, as a --locked build does, and writes
# the lock only if it would change it, so locked versions are kept. Comparing
# the file is stricter than --locked, which tolerates a leftover path entry.
# Running inside the staged tree applies its .cargo config and toolchain file.
for directory in "$@"; do
    lockfile=${directory}Cargo.lock
    echo "pre-commit: verify staged $lockfile from ${directory}Cargo.toml"
    (cd "$staged_tree/$directory" && cargo update --workspace)
    if ! cmp -s <(git show ":$lockfile") "$staged_tree/$lockfile"; then
        echo "pre-commit: $lockfile is stale for the staged manifests; Cargo would change it. Update and stage it before committing" >&2
        # diff exits 1 on a difference, which must not end the script here.
        diff -u --label "staged $lockfile" --label "expected $lockfile" \
            <(git show ":$lockfile") "$staged_tree/$lockfile" >&2 || true
        exit 1
    fi
done
