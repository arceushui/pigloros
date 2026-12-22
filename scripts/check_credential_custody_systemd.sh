#!/usr/bin/env bash
# Run the built Gateway under real systemd, once as the invoking non-root user
# and once as root, with LoadCredential= and LoadCredentialEncrypted=, so
# credential custody is checked against the inodes systemd actually creates.
# Hand-made directories with a wider ACL, a default ACL or an owner other than
# root must be refused. Needs passwordless sudo and no running unit of the
# names used here.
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
operations = ["session.read", "timeline.create"]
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

# The same root-owned shape made by hand is accepted when its ACL names only
# the service, and refused once it also names another user.
directory="/run/credentials/${provision}.service"
sudo mkdir -p /run/credentials
sudo mkdir -m 500 "${directory}"
trap 'sudo rm -rf "${directory}"' EXIT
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

refused_by_hand() {
  if output="$(provision_by_hand 2>&1)"; then
    echo "accepted: $1" >&2
    exit 1
  fi
  grep -F 'credential invalid' <<<"${output}"
}

sudo setfacl -d -m u:nobody:r "${directory}"
refused_by_hand 'a default ACL'
sudo setfacl -k "${directory}"

# A directory the service owns itself is refused by the deployed binary,
# private as it is.
sudo chown "${invoker}" "${directory}" "${directory}/${name}"
refused_by_hand 'a directory the service owns'
