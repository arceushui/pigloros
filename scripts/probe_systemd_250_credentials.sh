#!/usr/bin/env bash
# Record, and pin, the credential inodes systemd 250 (the stated minimum)
# creates, by booting it in a privileged container. Needs docker.
#
# systemd 250 mounts ramfs for credentials. ramfs has no POSIX ACLs, so for a
# non-root User= systemd changes the owner to that user instead of adding an
# ACL entry. The credential loader refuses that own-user shape.
set -euo pipefail

image=quay.io/fedora/fedora@sha256:c4e7506d9487909e2dd53f5ac864e5ce8fb84e0dde60778cbaf3533f6b2cf5ba
tag=pigloros-systemd-250
container=pigloros-systemd-250

printf 'FROM %s\nRUN dnf install -y systemd acl && dnf clean all\n' "${image}" |
  docker build --tag "${tag}" -
trap 'docker rm --force "${container}" >/dev/null' EXIT
docker run --detach --name "${container}" --privileged --env container=docker \
  --tmpfs /run --tmpfs /tmp "${tag}" /usr/lib/systemd/systemd >/dev/null
state=starting
for _ in $(seq 60); do
  state="$(docker exec "${container}" systemctl is-system-running 2>/dev/null || true)"
  [[ "${state}" == running || "${state}" == degraded ]] && break
  sleep 1
done
[[ "${state}" == running || "${state}" == degraded ]]

# systemd leaves the root mount private inside a container, so a credential
# mount would never reach the unit; a booted host has it shared.
docker exec "${container}" mount --make-rshared /

docker exec --interactive "${container}" bash -s <<'PROBE'
set -euo pipefail
systemctl --version | head -n 1
[[ "$(systemctl --version | head -n 1)" == 'systemd 250 '* ]]
useradd --system probe
printf 'secret' >/root/secret
systemd-creds encrypt --name=secret --with-key=host /root/secret /root/secret.cred
cat >/usr/local/bin/shape <<'SHAPE'
#!/usr/bin/env bash
set -euo pipefail
stat -f -c '%T' "${CREDENTIALS_DIRECTORY}"
stat -c '%u %a' "${CREDENTIALS_DIRECTORY}" "${CREDENTIALS_DIRECTORY}/secret"
getfacl -n --omit-header --absolute-names \
  "${CREDENTIALS_DIRECTORY}" "${CREDENTIALS_DIRECTORY}/secret"
SHAPE
chmod 755 /usr/local/bin/shape

# Print every shape before failing on any mismatch.
status=0
for user in probe root; do
  uid="$(id -u "${user}")"
  expected="$(printf '%s\n' ramfs "${uid} 500" "${uid} 400" \
    'user::r-x' 'group::---' 'other::---' '' \
    'user::r--' 'group::---' 'other::---')"
  for load in LoadCredential=secret:/root/secret \
    LoadCredentialEncrypted=secret:/root/secret.cred; do
    actual="$(systemd-run --collect --wait --pipe --quiet \
      -p User="${user}" -p "${load}" /usr/local/bin/shape)"
    echo "== User=${user} ${load%%=*}"
    echo "${actual}"
    diff <(echo "${expected}") <(echo "${actual}") || status=1
  done
done
exit "${status}"
PROBE
