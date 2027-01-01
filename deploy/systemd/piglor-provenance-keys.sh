#!/usr/bin/env bash
# Runs a provenance key command of this host under a systemd unit of its own, as
# the user of the inference service. What the command needs from the Gateway's
# database it asks the Gateway's program for, under that one's user, and hands
# it over. For switching on, restoring and starting again without the old key
# file it also makes the new file key and puts its credential in place. Run it
# as root.
set -euo pipefail
umask 077

readonly gateway=/usr/bin/piglor-gateway
readonly inference=/usr/bin/piglor-inference
readonly gateway_state=/var/lib/pigloros
readonly inference_state=/var/lib/pigloros-inference
readonly name=pigloros.provenance-keys
readonly credentials=/etc/credstore.encrypted
readonly final_credential="${credentials}/${name}.cred"
readonly new_credential="${credentials}/${name}.new.cred"
readonly old_credential="${credentials}/${name}.old.cred"
readonly note_directory=/etc/pigloros
readonly note="${note_directory}/provenance-keys.credential"
# Both users pass through it to the one file that is theirs.
readonly run_directory=/run/piglor-provenance-keys
# What the Gateway's program says for the command, and the list of lost keys that
# goes back.
readonly handed="${run_directory}/handed"
readonly lost="${run_directory}/lost"
readonly unit_prefix=piglor-inference-keys
# The Gateway's backup script looks for every unit of this name.
readonly gateway_unit_prefix=piglor-gateway-provenance-keys
readonly host_commands=(status switch-on show-second-place set-up-backup add-second-place
  enter-check-code change-recovery-key confirm-database start-again
  start-again-without-old-file restore)
readonly gateway_commands=(switch-on-facts facts noted record-lost)

say() {
  printf '%s\n' "$*" >&2
}

die() {
  say "$@"
  exit 1
}

usage() {
  die "Usage: piglor-provenance-keys.sh [--credential-is-lost] [--new-credential-is-lost] <command>
  status
  noted <database>
  switch-on <database>
  show-second-place <second-place>
  set-up-backup <recovery-public-key> <second-place> <source> <mount-point> <noted>...
  add-second-place <second-place> <source> <mount-point> <noted>...
  enter-check-code <check-code> <noted>...
  change-recovery-key <recovery-public-key> <noted>...
  confirm-database <database> [<unknown-keys>]
  start-again <database> [<unknown-keys>]
  start-again-without-old-file <database> [<recovery-public-key>] [unreadable]
  restore <second-place> <checking-key> <receipt|none> [<kept-out-keys>|unreadable] <noted>...
<noted> is every text that 'noted' shows now."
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

# run_unit <unit> <user> <--pipe|--pty> <program> <argument>...: runs the program
# as the user under the unit, with the unit's own "properties" added, and sets
# "ended" to how it ended, such as "exited 0".
run_unit() {
  local unit="$1" user="$2" stdio="$3"
  shift 3
  local result="${run_directory}/${unit}.result"
  local all=(
    "User=${user}"
    "Group=${user}"
    UMask=0077
    LimitCORE=0
    NoNewPrivileges=yes
    PrivateMounts=yes
    PrivateNetwork=yes
    "InaccessiblePaths=-/run/systemd/resolve -/run/avahi-daemon -/run/nscd -/run/dbus"
    "InaccessiblePaths=-/run/docker.sock -/run/docker -/run/cri-dockerd.sock -/run/containerd -/run/buildkit -/run/podman -/run/crio -/run/k3s"
    "InaccessiblePaths=-/run/lxd-installer.socket -/var/snap/lxd -/var/lib/lxd -/run/incus -/var/lib/incus -/run/snapd.socket -/run/snapd-snap.socket"
    PrivateTmp=yes
    ProtectHome=yes
    ProtectSystem=strict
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
    "${properties[@]}"
    # systemd-run reports a program that a signal stopped as a success, so the
    # unit writes down how it ended.
    "ExecStopPost=+/bin/sh -c 'echo \$\$EXIT_CODE \$\$EXIT_STATUS >${result}'"
  )

  local options=()
  local property
  for property in "${all[@]}"; do
    options+=(-p "${property}")
  done
  rm -f "${result}"
  systemd-run --unit="${unit}" --collect --wait --quiet "${stdio}" --expand-environment=no \
    "${options[@]}" -- "$@" || true
  while active "${unit}"; do
    sleep 1
  done
  ended=unknown
  if [[ -s "${result}" ]]; then
    ended="$(<"${result}")"
  fi
}

# ask_gateway <command> <argument>...: what the Gateway's program says of the
# database, on standard output. It is given no credential.
ask_gateway() {
  local unit="${gateway_unit_prefix}-$1"
  local properties=(
    StateDirectory=pigloros
    StateDirectoryMode=0700
    "ReadWritePaths=${gateway_state}"
    "ReadWritePaths=\"${database_directory}\""
  )
  run_unit "${unit}" pigloros --pipe "${gateway}" provenance-keys "$@"
  [[ "${ended}" == 'exited 0' ]]
}

# hand_over <file> <user>: makes the file readable by that user alone.
hand_over() {
  chown "$2:$2" "$1"
  chmod 0400 "$1"
}

# run_command <argument>...: runs the command in the inference service's program.
run_command() {
  local properties=(
    StateDirectory=pigloros-inference
    StateDirectoryMode=0700
    "ReadWritePaths=${inference_state}"
    "${loads[@]}"
  )
  if [[ -n "${place}" ]]; then
    properties+=("ReadWritePaths=\"$(realpath -- "${place}")\"")
  fi
  run_unit "${unit_prefix}-${command}" pigloros-inference "${stdio}" \
    "${inference}" provenance-keys "${command}" "$@"
}

# record_lost: has the database record the keys that starting again found lost.
# The next start is refused until it has.
record_lost() {
  hand_over "${lost}" pigloros
  ask_gateway record-lost "${database}" "${lost}" || die \
    "The new key file is written, but the database couldn't record the keys that it lacks. Don't" \
    "start the services: check the database, then run start-again, which names them again."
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

# What a command takes from the database, by the name of the question.
database=''
question=''
place=''
makes_key=false
case "${command}:$#" in
  status:0) ;;
  noted:1) database="$1" ;;
  switch-on:1) database="$1" question=switch-on-facts makes_key=true ;;
  show-second-place:1) place="$1" ;;
  set-up-backup:[1-4] | add-second-place:[1-3] | enter-check-code:1 | change-recovery-key:1) usage ;;
  restore:[1-3]) usage ;;
  set-up-backup:[1-9]*) place="$2" ;;
  add-second-place:[1-9]*) place="$1" ;;
  enter-check-code:[1-9]* | change-recovery-key:[1-9]*) ;;
  confirm-database:[12] | start-again:[12]) database="$1" question=facts ;;
  start-again-without-old-file:[123]) database="$1" question=facts makes_key=true ;;
  restore:[1-9]*) place="$1" makes_key=true ;;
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
install -d -m 0711 "${run_directory}"

# The status is read while the services run and while another command does.
if [[ "${command}" == status ]]; then
  if active "${unit_prefix}-status"; then
    die "The unit ${unit_prefix}-status.service is still running."
  fi
else
  exec 9>"${run_directory}/lock"
  flock --nonblock 9 || die "Another provenance key command is running."
  for other in "${host_commands[@]/#/${unit_prefix}-}" \
    "${gateway_commands[@]/#/${gateway_unit_prefix}-}"; do
    if [[ "${other}" != "${unit_prefix}-status" ]] && active "${other}"; then
      die "The unit ${other}.service is still running."
    fi
  done
  # A key assigned after the database was read would be taken for a lost one.
  for service in piglor-gateway piglor-inference; do
    if active "${service}"; then
      die "Stop both services first: systemctl stop piglor-gateway piglor-inference"
    fi
  done
  trap 'rm -f "${handed}" "${lost}"' EXIT
  rm -f "${handed}" "${lost}"
fi

if [[ "${command}" == noted ]]; then
  ask_gateway noted "${database}" || die "The database couldn't be read (${ended})."
  exit 0
fi
if [[ -n "${question}" ]]; then
  ask_gateway "${question}" "${database}" >"${handed}" ||
    die "The database couldn't be read (${ended}). Nothing was changed."
  hand_over "${handed}" pigloros-inference
  # The command gets the answer in place of the database.
  shift
  set -- "${handed}" "$@"
fi

if [[ "${makes_key}" == true ]]; then
  make_credentials
  loads=("LoadCredentialEncrypted=${name}:${new_credential}")
  if [[ "${load_old}" == true ]]; then
    loads+=("LoadCredentialEncrypted=${name}.old:${old_credential}")
  fi
else
  # The status goes on without one: it also prints what the service says.
  loads=()
  if [[ -e "${final_credential}" ]]; then
    opens "${final_credential}" "${name}" || die \
      "The credential ${final_credential} doesn't open. If a restore was begun, run it again." \
      "A TPM can fail for a moment: try again. If the credential is lost, restore, or start again" \
      "without the old file, with --credential-is-lost."
    loads=("LoadCredentialEncrypted=${name}:${final_credential}")
  elif [[ "${command}" != status && "${command}" != show-second-place ]]; then
    die "There is no credential for provenance keys: they aren't switched on on this host, or a" \
      "command that makes the credential was interrupted and has to be run again."
  fi
fi

case "${command}" in
  start-again | start-again-without-old-file)
    # The list of lost keys goes to a new file, and what the command says to
    # the terminal.
    run_command "$@" >"${lost}"
    ;;
  *) run_command "$@" ;;
esac

if [[ "${makes_key}" == false ]]; then
  case "${ended}" in
    'exited 0')
      if [[ "${command}" == start-again ]]; then
        record_lost
      fi
      ;;
    'exited '*) exit "${ended#exited }" ;;
    *) die "The command didn't run to its end (${ended}). Its outcome is unknown." ;;
  esac
  exit 0
fi
case "${ended}" in
  'exited 0')
    put_in_place
    if [[ "${command}" == start-again-without-old-file ]]; then
      record_lost
    fi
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
    # A starting again said what it finished into the file of the lost keys.
    [[ ! -s "${lost}" ]] || cat -- "${lost}" >&2
    put_in_place
    again="the command"
    if [[ "${command}" == start-again-without-old-file ]]; then
      again=start-again
    fi
    say "An earlier run was finished and its credential is in place, but what you asked for" \
      "wasn't done. Run ${again} if it is still needed."
    exit 81
    ;;
  *)
    die "The outcome is unknown (${ended}), so both credentials are kept. Run the same command again."
    ;;
esac
