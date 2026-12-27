#!/usr/bin/env bash
# Prepare the store that the EPF1 budget workloads start from, as root on the release VM of
# one mode, with the shipped binary at /usr/bin/piglor-gateway and the units of
# deploy/systemd installed. It runs only existing operator commands and stops at every step
# that needs a private key or a signature: those are the owner's.
#
#   setup-store.sh <local|air-gapped> begin
#   setup-store.sh <local|air-gapped> finish
#   setup-store.sh <local|air-gapped> save <ELB1S-file> <new-prepared-store-directory>
#
# Before `begin`, the owner installs these credentials in /etc/credstore.encrypted (see the
# Gateway README): pigloros.fork-admission-auth, pigloros.fork-admission-host-signer,
# pigloros.fork-classifier-profile, pigloros.local-erasure-signer and pigloros.release-trust.
# A VM without a trust state store also needs the owner-signed genesis TPS1 at
# /var/lib/pigloros/trust-policy-genesis.tps1 before `finish`.
set -euo pipefail

readonly STORE=/var/lib/pigloros
readonly CREDSTORE=/etc/credstore.encrypted
readonly BOOTSTRAP=piglor-gateway-epf1-bootstrap.service
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly HERE

die() {
  echo "setup-store.sh: $*" >&2
  exit 1
}

encrypt() { # credential-name plaintext-file
  systemd-creds encrypt --name="$1" --with-key=host+tpm2 "$2" "${CREDSTORE}/$1.cred"
  chmod 0600 "${CREDSTORE}/$1.cred"
}

require_credentials() {
  local name
  for name in "$@"; do
    [[ -f ${CREDSTORE}/${name}.cred ]] || die "the owner must install ${CREDSTORE}/${name}.cred"
  done
}

# The first `serve` of an empty store binds it to the mode.
bind_mode() {
  local -a isolation=() enter=()
  if [[ ${MODE} == air-gapped ]]; then
    isolation=(-p PrivateNetwork=yes -p NoNewPrivileges=yes -p CapabilityBoundingSet=
      -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
  fi
  systemd-run --unit="${BOOTSTRAP}" --collect -p Type=exec -p User=pigloros -p Group=pigloros \
    -p StateDirectory=pigloros -p StateDirectoryMode=0700 -p UMask=0007 "${isolation[@]}" \
    /usr/bin/piglor-gateway serve --profile "gateway-mode-${MODE}-v1" 127.0.0.1:8080 \
    "${STORE}/gateway.db"
  if [[ ${MODE} == air-gapped ]]; then
    enter=(nsenter --net --target "$(systemctl show -p MainPID --value "${BOOTSTRAP}")")
  fi
  local attempt
  for attempt in $(seq 30); do
    if "${enter[@]}" curl -fsS http://127.0.0.1:8080/health >/dev/null; then
      systemctl stop "${BOOTSTRAP}"
      return
    fi
    sleep 1
  done
  systemctl stop "${BOOTSTRAP}"
  die "the bootstrap serve did not answer /health after ${attempt} attempts"
}

begin() {
  require_credentials pigloros.fork-admission-auth pigloros.fork-admission-host-signer \
    pigloros.fork-classifier-profile pigloros.local-erasure-signer pigloros.release-trust
  install -d -o pigloros -g pigloros -m 0700 "${STORE}"
  [[ -z $(find "${STORE}" -mindepth 1 -maxdepth 1 ! -name 'trust-state.db*' \
    ! -name 'trust-policy-*.tps1' -print -quit) ]] ||
    die "${STORE} already holds a store: move it away first"
  bind_mode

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
  systemctl start piglor-gateway-local-principal-provision.service

  cat <<'OWNER'
OWNER STEP: record the consent on the Principal's consent Timeline, signed by the subject
01JC0GATEWAYF1XTVREACT0R00, with this grant document:

  [consent]
  subject = "01JC0GATEWAYF1XTVREACT0R00"
  grantee = "01JC0GATEWAYF1XTVREACT0R00"
  [[consent.grants]]
  purpose = "operation"
  modalities = 0
  min_geo_resolution = 0
  fork_permitted = true
  export_permitted = true
  retention_days = 0
  expiry_secs = 0

(`piglor-owner grant-consent` works only on an installed owner store; see the README.)
Then run: setup-store.sh <mode> finish
OWNER
}

finish() {
  # The second phase commits the consent-bound grants.
  systemctl start piglor-gateway-local-principal-provision.service
  systemctl start piglor-gateway-fork-admission-provision.service

  cat >"${SCRATCH}/world-bodies.toml" <<'DOCUMENT'
schema_version = 1
bodies = ["01JC0GATEWAYF1XTVREB0DY000"]
DOCUMENT
  encrypt pigloros.world-bodies "${SCRATCH}/world-bodies.toml"
  # Before the erasure identity exists, so the unit needs no trust credentials.
  systemctl start piglor-gateway-world-bodies-provision.service

  if [[ ! -f ${STORE}/trust-state.db ]]; then
    [[ -f ${STORE}/trust-policy-genesis.tps1 ]] ||
      die "the owner must sign the genesis TPS1 and copy it to ${STORE}"
    systemctl start piglor-gateway-trust-state-provision.service
  fi
  systemctl start piglor-gateway-local-erasure-provision.service
  install -d -m 0700 "${WORK}"
  mv "${STORE}/local-erasure-bundle.elb1" "${WORK}/local-erasure-bundle.elb1"

  cat <<OWNER
OWNER STEP: sign ${WORK}/local-erasure-bundle.elb1 into an ELB1S with the
erasure-bundle/ root (sign-conformance-report, fixtures/conformance/trust/README.md).
Then run: setup-store.sh ${MODE} save <ELB1S-file> <new-prepared-store-directory>
OWNER
}

save() { # signature-file new-directory
  [[ $# -eq 2 ]] || die "save needs the ELB1S file and a new directory"
  [[ ! -e $2 ]] || die "$2 exists"
  encrypt pigloros.local-erasure-bundle "${WORK}/local-erasure-bundle.elb1"
  encrypt pigloros.local-erasure-bundle-signature "$1"
  install -d /etc/systemd/system/piglor-gateway.service.d
  install -m 0644 "${HERE}/drop-ins/${MODE}.conf" /etc/systemd/system/piglor-gateway.service.d/
  systemctl daemon-reload
  # An enabled unit stays loaded, so its exit status can be read after a stop.
  systemctl enable piglor-gateway.service
  install -d -m 0700 "$2"
  find "${STORE}" -mindepth 1 -maxdepth 1 ! -name 'trust-state.db*' -exec cp -a -t "$2" {} +
  echo "Prepared store saved to $2"
}

[[ $# -ge 2 ]] || die "usage: setup-store.sh <local|air-gapped> <begin|finish|save> ..."
readonly MODE=$1 STAGE=$2
shift 2
[[ ${MODE} == local || ${MODE} == air-gapped ]] || die "unknown mode ${MODE}"
[[ ${STAGE} == begin || ${STAGE} == finish || ${STAGE} == save ]] || die "unknown stage ${STAGE}"
[[ ${EUID} -eq 0 ]] || die "run as root"
! systemctl is-active --quiet piglor-gateway.service || die "stop piglor-gateway.service first"
readonly WORK=/root/epf1-budgets-${MODE}
SCRATCH=$(mktemp -d)
readonly SCRATCH
trap 'rm -rf -- "${SCRATCH}"' EXIT
"${STAGE}" "$@"
