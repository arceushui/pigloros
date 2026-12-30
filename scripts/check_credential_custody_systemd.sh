#!/usr/bin/env bash
# Run the built Gateway under real systemd, once as the invoking non-root user
# and once as root, with LoadCredential= and LoadCredentialEncrypted=, so
# credential custody is checked against the inodes systemd actually creates.
# Hand-made directories with a wider ACL, a default ACL or the shape an
# unsupported host hands out must be refused. Needs passwordless sudo and no
# running unit of the names used here.
set -euo pipefail

binary="$(realpath "${1:?usage: check_credential_custody_systemd.sh <piglor-gateway>}")"
invoker="$(id -un)"
if [[ "${invoker}" == root ]]; then
  echo 'run as a non-root user so both credential shapes are exercised' >&2
  exit 1
fi

name=pigloros.local-principal
work="$(mktemp -d)"
chmod 755 "${work}"
cat >"${work}/local-principal.toml" <<'TOML'
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["01JC0GATEWAYQ0CA1ACT0R0000"]
operations = ["session.read", "timeline.create", "timeline.signals.append"]
TOML
sudo systemd-creds encrypt --name="${name}" --with-key=host \
  "${work}/local-principal.toml" "${work}/local-principal.cred"

# The provisioning command accepts only this unit's credential directory.
provision=piglor-gateway-local-principal-provision
bind=piglor-gateway-custody-bind
trap 'sudo journalctl --no-pager -u "${bind}.service" -u "${provision}.service" >&2' ERR

port=18470
for user in "${invoker}" root; do
  port=$((port + 1))
  state="${work}/${user}"
  mkdir -m 700 "${state}"
  sudo chown "${user}" "${state}"

  # Provisioning only writes a store that a first serve has bound.
  sudo systemd-run --unit="${bind}" --collect --service-type=exec \
    -p User="${user}" -p KillSignal=SIGINT -- \
    "${binary}" serve --profile gateway-mode-local-v1 "127.0.0.1:${port}" "${state}/gateway.db"
  listening=false
  for _ in $(seq 60); do
    if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
      listening=true
      break
    fi
    sleep 0.5
  done
  [[ "${listening}" == true ]]
  sudo systemctl stop "${bind}.service"

  for load in \
    "LoadCredential=${name}:${work}/local-principal.toml" \
    "LoadCredentialEncrypted=${name}:${work}/local-principal.cred"; do
    sudo systemd-run --unit="${provision}" --collect --wait --pipe \
      -p User="${user}" -p "${load}" -- \
      "${binary}" provision-local-principal "${state}/gateway.db"
    echo "credential custody accepted: User=${user} ${load%%=*}"
  done
done

# A shipped build on a host without a key file takes no person's data: a
# signal is refused before its Timeline is looked up.
sudo systemd-run --unit="${bind}" --collect --service-type=exec \
  -p User="${invoker}" -p KillSignal=SIGINT -- \
  "${binary}" serve --profile gateway-mode-local-v1 "127.0.0.1:${port}" \
  "${work}/${invoker}/gateway.db"
for _ in $(seq 60); do
  if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
    break
  fi
  sleep 0.5
done
actor=01JC0GATEWAYQ0CA1ACT0R0000
signal="{\"entity_id\":\"${actor}\",\"dimension\":\"trust\",\"value\":0.5,\"subject\":\"drill\"}"
status="$(curl -sS -o "${work}/answer" -w '%{http_code}' \
  -H 'content-type: application/json' -H "x-piglor-actor-entity: ${actor}" -d "${signal}" \
  "http://127.0.0.1:${port}/v1/timelines/01JC0GATEWAYQ0CA1T1ME0000A/signals")"
cat "${work}/answer"
[[ "${status}" == 409 ]]
grep -q '"code":"incompatible-profile"' "${work}/answer"
sudo systemctl stop "${bind}.service"

# The same root-owned shape made by hand is accepted when its ACL names only
# the service, and refused once it also names another user.
directory="/run/credentials/${provision}.service"
sudo mkdir -p /run/credentials
sudo mkdir -m 500 "${directory}"
trap 'sudo umount --quiet "${directory}" || true; sudo rm -rf "${directory}"' EXIT
sudo install -m 400 "${work}/local-principal.toml" "${directory}/${name}"
sudo setfacl -m "u:${invoker}:r-x" "${directory}"
sudo setfacl -m "u:${invoker}:r" "${directory}/${name}"
provision_by_hand() {
  CREDENTIALS_DIRECTORY="${directory}" \
    "${binary}" provision-local-principal "${work}/${invoker}/gateway.db"
}
provision_by_hand
echo 'credential custody accepted: hand-made directory naming only the service'

for target in "${directory}" "${directory}/${name}"; do
  sudo setfacl -m u:nobody:r "${target}"
  if output="$(provision_by_hand 2>&1)"; then
    echo "a wider ACL on ${target} was accepted" >&2
    exit 1
  fi
  grep -F 'credential invalid' <<<"${output}"
  sudo setfacl -x u:nobody "${target}"
  provision_by_hand
done

# refused <what> <command...>: the command must fail the custody check.
refused() {
  local what="$1"
  shift
  if output="$("$@" 2>&1)"; then
    echo "accepted: ${what}" >&2
    exit 1
  fi
  grep -F 'credential invalid' <<<"${output}"
  echo "credential custody refused: ${what}"
}
sudo install -m 400 "${work}/local-principal.toml" "${directory}/pigloros.unknown"
sudo setfacl -m "u:${invoker}:r" "${directory}/pigloros.unknown"
refused 'a credential that the command does not know' provision_by_hand
sudo rm "${directory}/pigloros.unknown"

provision_by_hand_as_root() {
  sudo env CREDENTIALS_DIRECTORY="${directory}" \
    "${binary}" provision-local-principal "${work}/root/gateway.db"
}

# fresh_directory <owner>: an empty directory only <owner> may reach.
fresh_directory() {
  sudo umount --quiet "${directory}" || true
  sudo rm -rf "${directory}"
  sudo install -d -m 700 -o "$1" "${directory}"
}

# add_credential <owner>: the credential, then take the write bit away.
add_credential() {
  sudo install -m 400 -o "$1" "${work}/local-principal.toml" "${directory}/${name}"
  sudo chmod 500 "${directory}"
}

sudo setfacl -d -m u:nobody:r "${directory}"
refused 'a default ACL' provision_by_hand
sudo setfacl -k "${directory}"

# A private directory the service built itself is refused: the deployed binary
# does not carry the hand-built-credentials feature.
fresh_directory "${invoker}"
sudo install -m 400 -o "${invoker}" "${work}/local-principal.toml" "${directory}/${name}"
refused 'a 0700 directory the service built itself' provision_by_hand

# Some unsupported hosts mount ramfs for credentials: systemd below 254, and
# systemd on a kernel below Linux 6.4, which has no tmpfs noswap. ramfs has no
# ACLs, so a non-root service gets its credentials by ownership instead, and the
# deployed binary refuses them at startup. No hosted runner produces that, so
# both shapes are built here.
fresh_directory "${invoker}"
sudo mount -t ramfs -o mode=700 ramfs "${directory}"
sudo chown "${invoker}" "${directory}"
add_credential "${invoker}"
sudo mount -o remount,ro "${directory}"
refused 'the non-root ramfs shape of an unsupported host' provision_by_hand

# A root service gets the same owner and modes on ramfs as on tmpfs; ramfs is
# refused because its default ACL cannot be queried.
fresh_directory root
add_credential root
provision_by_hand_as_root
echo 'credential custody accepted: the root shape on tmpfs'
fresh_directory root
sudo mount -t ramfs -o mode=700 ramfs "${directory}"
add_credential root
sudo mount -o remount,ro "${directory}"
refused 'the root ramfs shape of an unsupported host' provision_by_hand_as_root

# The shipped serve units in both modes, without and with the Fork drop-in:
# their lines reach the Gateway's own journal and the metrics file appears.
"$(dirname "$0")/check_gateway_telemetry_systemd.py" "${binary}"
