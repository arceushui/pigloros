#!/usr/bin/env bash
# The workload's part of preparing a store for the EPF1 budget runs, as root on a release VM.
# The install, the first start, the trust state store, the erasure bundle and the serve unit
# follow "Installing on a host" in apps/piglor-gateway/README.md; this script adds the
# documents the workload lists need and saves the result. It never makes or reads a private
# key: every such step is the owner's. The saved store has a proven backup of its key file at
# the second place, so every run is made with one.
#
#   setup-store.sh principal          after the README's first start, the Gateway stopped
#   setup-store.sh consent            after the erasure bundle and the resident keys
#   setup-store.sh save <directory>   after the README's Serve step, the proof and a stop
set -euo pipefail
umask 077

readonly STORE=/var/lib/pigloros
readonly CREDSTORE=/etc/credstore.encrypted
# The second place that the shipped erasure drop-ins name.
readonly PLACE=/mnt/keys/gateway
readonly KEYS=/usr/local/sbin/piglor-gateway-resident-keys
# The wrappers run a copy of this script, so they say where the reviewed scripts are.
readonly TOOLS=${EPF1_SCRIPTS:-$(dirname -- "${BASH_SOURCE[0]}")/..}

die() {
  echo "setup-store.sh: $*" >&2
  exit 1
}

encrypt() { # credential-name plaintext-file
  systemd-creds encrypt --name="$1" --with-key=host+tpm2 --tpm2-pcrs= "$2" "${CREDSTORE}/$1.cred"
}

principal() {
  [[ -f ${STORE}/gateway.db ]] || die "do the README's first start first"
  # A person's host must never get the workloads' Principal: it would pass for trial state.
  [[ ! -e ${CREDSTORE}/pigloros.local-principal.cred ]] ||
    die "this host already has a Local Principal; this stage is for a new first start"
  python3 "${TOOLS}/epf1_budget_tool.py" check-new-store "${STORE}" ||
    die "this stage is for a new first start"

  cat >"${SCRATCH}/local-principal.toml" <<'DOCUMENT'
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["01JC0GATEWAYF1XTVREACT0R00"]
governance_record_id = "01JC0GATEWAYW90G0VERN00001"
operations = [
  "session.read",
  "timeline.create",
  "timeline.events.read",
  "timeline.projection.read",
  "timeline.signals.append",
  "world.action.v1.submit",
  "preference.create",
  "option-spec.create",
  "scenario-room.create",
  "scenario-room.derive",
  "decision-preview.create",
  "decision-preview.read",
  "export.create",
  "export.read",
  "export.member.read",
  "replay.create",
  "replay.read",
  "fork.create",
  "fork.read",
  "ensemble.create",
  "ensemble.read",
]

[consent]
subject_entity_id = "01JC0GATEWAYF1XTVREACT0R00"
grantee_entity_id = "01JC0GATEWAYF1XTVREACT0R00"

[[consent.grants]]
purpose = "operation"
data_categories = ["export", "fork", "ensemble"]
export_permitted = true
fork_permitted = true
DOCUMENT
  encrypt pigloros.local-principal "${SCRATCH}/local-principal.toml"
  # Without resident keys this records the root grant and opens the consent Timeline only.
  systemctl start piglor-gateway-local-principal-provision.service

  cat >"${SCRATCH}/world-bodies.toml" <<'DOCUMENT'
schema_version = 1
bodies = ["01JC0GATEWAYF1XTVREB0DY000"]
DOCUMENT
  encrypt pigloros.world-bodies "${SCRATCH}/world-bodies.toml"
  # Before the erasure identity exists, so the unit needs no trust credentials.
  systemctl start piglor-gateway-world-bodies-provision.service

  cat <<'OWNER'
OWNER STEPS, in this order:
1. "Installing on a host", Provision steps 4 (trust state), 5 (erasure bundle) and 6 (export
   signing key) of the Gateway README. Sign the TPS1 and the ELB1 on your own computer, with
   the passphrase-encrypted keys of the signing tool those steps name (trust-snapshot,
   sign-erasure-bundle).
2. Switch the resident keys on (resident-keys switch-on).
3. Install the pigloros.gateway-revocation-signer credential.
Then run: setup-store.sh consent
OWNER
}

consent() {
  [[ -f ${CREDSTORE}/pigloros.gateway-revocation-signer.cred ]] ||
    die "the owner must install pigloros.gateway-revocation-signer.cred first"
  # The second run records the document's consent grants.
  systemctl start piglor-gateway-local-principal-provision.service
  cat <<'OWNER'
OWNER STEPS, in this order. "Setting up the backup and proving it" is in
docs/resident-keys-operator-guide.md; use a recovery key made for this trial.
1. Mount another disk at /mnt/keys/gateway, make the directory for pigloros alone (mode 0700),
   and do steps 1 to 3 of that section with it.
2. Do the README's Serve step, which names the directory and writes the copy there. Check
   /health and stop the Gateway.
3. Prove the copy: steps 5 and 6 of that section.
Then run: setup-store.sh save <directory>
OWNER
}

save() { # new-directory
  [[ $# -eq 1 ]] || die "save needs a new directory"
  local target=${1%/}
  local partial=${target}.partial
  [[ ! -e ${target} ]] || die "${target} exists"
  [[ ! -e ${partial} ]] || die "${partial} is left from a failed save: remove it"
  [[ -f ${PLACE}/resident-keys.v1.copy ]] ||
    die "there is no copy of the key file at ${PLACE}: set the backup up and serve first"
  local status
  status=$("${KEYS}" status)
  [[ ${status} == *"Check code: entered"* && ${status} != *"No proven backup"* ]] ||
    die "the backup isn't proven: open the copy and enter its check code, or see resident-keys status"
  install -d -m 0700 "${partial}"
  # The trust state store is provisioned once per build on each VM and never restored.
  find "${STORE}" -mindepth 1 -maxdepth 1 ! -name 'trust-state.db*' \
    -exec cp -a -t "${partial}" {} +
  mv -T "${partial}" "${target}"
  echo "Prepared store saved to ${target}"
}

[[ $# -ge 1 ]] || die "usage: setup-store.sh <principal|consent|save <directory>>"
readonly STAGE=$1
shift
[[ ${STAGE} == principal || ${STAGE} == consent || ${STAGE} == save ]] ||
  die "unknown stage ${STAGE}"
[[ ${EUID} -eq 0 ]] || die "run as root"
! systemctl is-active --quiet piglor-gateway.service || die "stop piglor-gateway.service first"
SCRATCH=$(mktemp -d)
readonly SCRATCH
trap 'rm -rf -- "${SCRATCH}"' EXIT
"${STAGE}" "$@"
