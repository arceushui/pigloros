#!/usr/bin/env bash
# The acceptance run's store: scripts/epf1_budgets/setup-store.sh with the
# operations the clean-room client's walkthrough needs on top, added to the
# Local Principal. Its stages and arguments are that script's.
set -euo pipefail
umask 077

die() {
  echo "setup-store.sh: $*" >&2
  exit 1
}

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly HERE
SCRIPT=$(mktemp)
readonly SCRIPT
trap 'rm -f -- "${SCRIPT}"' EXIT

sed 's/^  "ensemble\.read",$/&\n  "consent.revoke",\n  "erasure.request",\n  "erasure.read",/' \
  "${HERE}/../epf1_budgets/setup-store.sh" >"${SCRIPT}"
[[ $(grep -cE '^  "(consent\.revoke|erasure\.request|erasure\.read)",$' "${SCRIPT}") == 3 ]] ||
  die "the budget setup script no longer lists its operations as expected"
EPF1_SCRIPTS="${HERE}/.." bash "${SCRIPT}" "$@"
