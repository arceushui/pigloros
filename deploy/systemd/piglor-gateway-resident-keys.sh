#!/usr/bin/env bash
# Runs a resident key command of this host under its own systemd unit. For
# switching on, restoring and starting again without the old key file it also
# makes the new file key and puts its credential in place. Run it as root.
set -euo pipefail
umask 077

readonly binary=/usr/bin/piglor-gateway
readonly state_directory=/var/lib/pigloros
readonly name=pigloros.resident-keys
readonly credentials=/etc/credstore.encrypted
readonly final_credential="${credentials}/${name}.cred"
readonly new_credential="${credentials}/${name}.new.cred"
readonly old_credential="${credentials}/${name}.old.cred"
readonly note_directory=/etc/pigloros
readonly note="${note_directory}/resident-keys.credential"
readonly run_directory=/run/piglor-gateway-resident-keys
readonly unit_prefix=piglor-gateway-resident-keys
readonly host_commands=(status switch-on show-second-place set-up-backup add-second-place
  enter-check-code change-recovery-key confirm-database start-again
  start-again-without-old-file restore)

say() {
  printf '%s\n' "$*" >&2
}

die() {
  say "$@"
  exit 1
}

usage() {
  die "Usage: piglor-gateway-resident-keys.sh [--credential-is-lost] [--new-credential-is-lost] <command>
The commands are those of 'piglor-gateway resident-keys' that run on the host:
${host_commands[*]}"
}

# opens <file> <name>: whether systemd can decrypt the credential.
opens() {
  systemd-creds decrypt --name="$2" "$1" - >/dev/null
}

active() {
  case "$(systemctl show --property=ActiveState --value "$1.service")" in
    inactive | failed) return 1 ;;
    *) return 0 ;;
  esac
}

check_absolute() {
  [[ "$1" == /* ]] || die "The path $1 isn't absolute."
}

# check_directory <directory>: a unit is given this directory to write in. It
# has to reach it, by the path given and by the resolved one, and / is too much.
check_directory() {
  check_absolute "$1"
  local resolved path
  resolved="$(realpath -- "$1")"
  [[ "${resolved}" != / ]] || die "The units can't be given all of /: use a directory of its own."
  for path in "$1" "${resolved}"; do
    case "${path}/" in
      /home/* | /root/* | /tmp/* | /var/tmp/* | /run/user/*)
        die "The units can't reach $1: put it outside the home and temporary directories."
        ;;
      *) ;;
    esac
    case "${path}" in
      *[\"\\]*) die "The path $1 has a quote or a backslash, which the units can't take." ;;
      *) ;;
    esac
  done
}

# encrypt <name> <file>: makes a credential of what comes on standard input, for
# put_credential to put in place.
encrypt() {
  systemd-creds encrypt --name="$1" "${key_options[@]}" - "$2.tmp"
}

# put_credential <file>: replaces the file whole. Only after a pipeline into
# encrypt has succeeded, so what couldn't be read never replaces anything.
put_credential() {
  sync "$1.tmp"
  mv -f "$1.tmp" "$1"
  sync "${credentials}"
}

# write_note <file>: what the credential made now is bound to.
write_note() {
  printf '%s\n' "${binding}" >"$1"
  chmod 0644 "$1"
}

# Step 1: the new credential and, beside it, the present one under its old name.
make_credentials() {
  local binding final_opens
  [[ -d "${credentials}" ]] || install -d -m 0700 "${credentials}"
  [[ -d "${note_directory}" ]] || install -d -m 0755 "${note_directory}"
  rm -f "${new_credential}.tmp" "${old_credential}.tmp" "${final_credential}.tmp"
  if systemd-creds has-tpm2 >/dev/null 2>&1; then
    binding=host+tpm2
    # Bound to the chip and not to the state of Secure Boot.
    key_options=(--with-key=host+tpm2 --tpm2-pcrs=)
  else
    binding=host
    key_options=(--with-key=host)
    say "Warning: this host has no usable TPM. A copy of its disk holds everything."
  fi

  if [[ -e "${new_credential}" ]] && ! opens "${new_credential}" "${name}"; then
    [[ "${new_credential_is_lost}" == true ]] || die \
      "The new credential of an earlier run doesn't open. A key file may depend on it, and a TPM" \
      "can fail for a moment: try again. Only if it is lost, run this with --new-credential-is-lost."
    rm -f "${new_credential}" "${note}.new"
  fi
  if [[ ! -e "${new_credential}" ]]; then
    write_note "${note}.new"
    head -c 32 /dev/urandom | encrypt "${name}" "${new_credential}"
    put_credential "${new_credential}"
  fi

  final_opens=false
  if [[ -e "${final_credential}" ]]; then
    if opens "${final_credential}" "${name}"; then
      final_opens=true
    else
      [[ "${credential_is_lost}" == true ]] || die \
        "The credential ${final_credential} doesn't open. A key file may depend on it, and a TPM" \
        "can fail for a moment: try again. Only if it is lost, run this with --credential-is-lost."
    fi
  fi
  # The old copy of an interrupted run holds the key that was in use: it
  # becomes the present credential again.
  if [[ "${final_opens}" == false && -e "${old_credential}" ]]; then
    if opens "${old_credential}" "${name}.old"; then
      rm -f "${note}"
      sync "${note_directory}"
      systemd-creds decrypt --name="${name}.old" "${old_credential}" - |
        encrypt "${name}" "${final_credential}"
      put_credential "${final_credential}"
      write_note "${note}"
      final_opens=true
    else
      # Going on could replace a key file that it opens later.
      [[ "${credential_is_lost}" == true ]] || die \
        "The credential ${old_credential} doesn't open. A key file may depend on it, and a TPM" \
        "can fail for a moment: try again. Only if it is lost, run this with --credential-is-lost."
    fi
  fi

  load_old="${final_opens}"
  if [[ "${load_old}" == true ]]; then
    systemd-creds decrypt --name="${name}" "${final_credential}" - |
      encrypt "${name}.old" "${old_credential}"
    put_credential "${old_credential}"
  fi
}

# Step 3: the new credential becomes the one in use.
put_in_place() {
  rm -f "${old_credential}" "${note}"
  # Neither may come back once the present credential has changed.
  sync "${credentials}"
  sync "${note_directory}"
  mv -f "${new_credential}" "${final_credential}"
  sync "${credentials}"
  if [[ -e "${note}.new" ]]; then
    sync "${note}.new"
    mv -f "${note}.new" "${note}"
    sync "${note_directory}"
  fi
}

# run_unit <--pipe|--pty> <argument>...: runs the program under the unit of the
# command and sets "ended" to how it ended, such as "exited 0".
run_unit() {
  local stdio="$1"
  shift
  local unit="${unit_prefix}-${command}"
  local result="${run_directory}/${unit}.result"
  local properties=(
    User=pigloros
    Group=pigloros
    UMask=0077
    StateDirectory=pigloros
    StateDirectoryMode=0700
    NoNewPrivileges=yes
    PrivateMounts=yes
    PrivateNetwork=yes
    "InaccessiblePaths=-/run/systemd/resolve -/run/avahi-daemon -/run/nscd -/run/dbus"
    "InaccessiblePaths=-/run/docker.sock -/run/docker -/run/cri-dockerd.sock -/run/containerd -/run/buildkit -/run/podman -/run/crio -/run/k3s"
    "InaccessiblePaths=-/run/lxd-installer.socket -/var/snap/lxd -/var/lib/lxd -/run/incus -/var/lib/incus -/run/snapd.socket -/run/snapd-snap.socket"
    PrivateTmp=yes
    ProtectHome=yes
    ProtectSystem=strict
    "ReadWritePaths=${state_directory}"
    CapabilityBoundingSet=
    AmbientCapabilities=
    SystemCallFilter=@system-service
    SystemCallErrorNumber=EPERM
    SystemCallArchitectures=native
    ProtectKernelTunables=yes
    ProtectKernelModules=yes
    ProtectKernelLogs=yes
    ProtectControlGroups=yes
    ProtectClock=yes
    ProtectHostname=yes
    RestrictNamespaces=yes
    RestrictAddressFamilies=AF_UNIX
    LockPersonality=yes
    MemoryDenyWriteExecute=yes
    RestrictRealtime=yes
    RestrictSUIDSGID=yes
  )
  if [[ -n "${database}" ]]; then
    properties+=("ReadWritePaths=\"${database_directory}\"")
  fi
  if [[ -n "${place}" ]]; then
    properties+=("ReadWritePaths=\"$(realpath -- "${place}")\"")
  fi
  properties+=("${loads[@]}")
  # systemd-run reports a program that a signal stopped as a success, so the
  # unit writes down how it ended.
  properties+=("ExecStopPost=+/bin/sh -c 'echo \$\$EXIT_CODE \$\$EXIT_STATUS >${result}'")

  local options=()
  local property
  for property in "${properties[@]}"; do
    options+=(-p "${property}")
  done
  rm -f "${result}"
  systemd-run --unit="${unit}" --collect --wait --quiet "${stdio}" --expand-environment=no \
    "${options[@]}" -- "${binary}" resident-keys "${command}" "$@" || true
  while active "${unit}"; do
    sleep 1
  done
  ended=unknown
  if [[ -s "${result}" ]]; then
    ended="$(<"${result}")"
  fi
}

credential_is_lost=false
new_credential_is_lost=false
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --credential-is-lost) credential_is_lost=true ;;
    --new-credential-is-lost) new_credential_is_lost=true ;;
    *) usage ;;
  esac
  shift
done
[[ $# -gt 0 ]] || usage
command="$1"
shift

database=''
place=''
makes_key=false
case "${command}:$#" in
  status:0) ;;
  switch-on:1) database="$1" makes_key=true ;;
  show-second-place:2) database="$1" place="$2" ;;
  set-up-backup:5) database="$1" place="$3" ;;
  add-second-place:4) database="$1" place="$2" ;;
  enter-check-code:2 | change-recovery-key:2) database="$1" ;;
  confirm-database:[12] | start-again:[12]) database="$1" ;;
  start-again-without-old-file:[123]) database="$1" makes_key=true ;;
  restore:[45]) database="$1" place="$2" makes_key=true ;;
  *) usage ;;
esac

[[ "${EUID}" == 0 ]] || die "Run this as root."
if [[ -n "${database}" ]]; then
  check_absolute "${database}"
  [[ -f "${database}" ]] || die "There is no database ${database}."
  database_directory="$(dirname "$(realpath -- "${database}")")"
  check_directory "$(dirname "${database}")"
  check_directory "${database_directory}"
fi
if [[ -n "${place}" ]]; then
  check_absolute "${place}"
  [[ -d "${place}" ]] || die "There is no directory ${place}."
  check_directory "${place}"
fi
stdio=--pipe
if [[ "${command}" == restore ]]; then
  [[ -t 0 && -t 1 ]] || die "A restore asks for the recovery key: run it at a terminal."
  stdio=--pty
fi
install -d -m 0700 "${run_directory}"

# The status is read while the town runs and while another command does.
if [[ "${command}" == status ]]; then
  if active "${unit_prefix}-status"; then
    die "The unit ${unit_prefix}-status.service is still running."
  fi
else
  exec 9>"${run_directory}/lock"
  flock --nonblock 9 || die "Another resident key command is running."
  for other in "${host_commands[@]}"; do
    if [[ "${other}" != status ]] && active "${unit_prefix}-${other}"; then
      die "The unit ${unit_prefix}-${other}.service is still running."
    fi
  done
  if active piglor-gateway; then
    die "Stop the Gateway first: systemctl stop piglor-gateway"
  fi
fi

if [[ "${makes_key}" == true ]]; then
  make_credentials
  loads=("LoadCredentialEncrypted=${name}:${new_credential}")
  if [[ "${load_old}" == true ]]; then
    loads+=("LoadCredentialEncrypted=${name}.old:${old_credential}")
  fi
else
  [[ -e "${final_credential}" ]] || die \
    "There is no credential for resident keys: they aren't switched on on this host, or a" \
    "command that makes the credential was interrupted and has to be run again."
  opens "${final_credential}" "${name}" || die \
    "The credential ${final_credential} doesn't open. If a restore was begun, run it again." \
    "A TPM can fail for a moment: try again. If the credential is lost, restore, or start again" \
    "without the old file, with --credential-is-lost."
  loads=("LoadCredentialEncrypted=${name}:${final_credential}")
fi

run_unit "${stdio}" "$@"

if [[ "${makes_key}" == false ]]; then
  case "${ended}" in
    'exited '*) exit "${ended#exited }" ;;
    *) die "The command didn't run to its end (${ended}). Its outcome is unknown." ;;
  esac
fi
case "${ended}" in
  'exited 0')
    put_in_place
    ;;
  'exited 80')
    rm -f "${new_credential}" "${note}.new"
    # An old copy that wasn't made from the present credential may be all that
    # opens the key file.
    if [[ "${load_old}" == true ]]; then
      rm -f "${old_credential}"
    fi
    exit 80
    ;;
  'exited 81')
    put_in_place
    say "An earlier run was finished and its credential is in place, but what you asked for" \
      "wasn't done. Run the command again if it is still needed."
    exit 81
    ;;
  *)
    die "The outcome is unknown (${ended}), so both credentials are kept. Run the same command again."
    ;;
esac
