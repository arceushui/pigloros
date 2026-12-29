# Records the packaged-closure state that ADR-087 gate 5 asks #444 to show.
# writeShellApplication adds the shebang, errexit, nounset and pipefail.
# Every file is raw command output; scripts/check_qemu_closure_evidence.py on
# the host owns every judgement. A missing `status` file means no evidence.

# The state of the task whose stat file is $1, or nothing once it is gone.
# Fails if the task's directory exists but its stat cannot be read. The comm
# field may hold spaces, so fields are read after its last ')'.
task_state() { # STAT_FILE
  local stat fields
  if ! stat="$(cat "$1")"; then
    [[ ! -e ${1%/stat} ]]
    return
  fi
  read -r -a fields <<<"${stat##*) }"
  printf '%s %s\n' "${fields[0]}" "${fields[19]}"
}

# The start time of PID, or nothing once every one of its threads has exited.
# A zombie thread-group leader whose other threads still run is a process
# that still exists, so it keeps its start time.
start_time() { # PID
  local state task
  state="$(task_state "/proc/$1/stat")" || return 1
  [[ -n ${state} ]] || return 0
  if [[ ${state%% *} == [ZX] ]]; then
    for task in "/proc/$1/task/"*/stat; do
      task="$(task_state "${task}")" || return 1
      if [[ -n ${task} && ${task%% *} != [ZX] ]]; then
        printf '%s\n' "${state#* }"
        return 0
      fi
    done
    return 0
  fi
  printf '%s\n' "${state#* }"
}

# `PID<TAB>command line` for each process still running the straggler's orphan:
# the attempt's /adapter as "idle 600000" (leave_orphan in the evidence
# adapter), far longer than the attempt, so only the provider can have ended it.
# Fails if a live process cannot be read, or if no process was read at all.
orphan_processes() { # PROC_ROOT
  local directory cmdline seen=0
  for directory in "$1"/[0-9]*; do
    if ! cmdline="$(tr '\0' ' ' <"${directory}/cmdline")"; then
      [[ ! -e ${directory} ]] || return 1
      continue
    fi
    seen=1
    cmdline="${cmdline% }"
    if [[ ${cmdline} =~ (^|/)adapter\ idle\ 600000$ ]]; then
      printf '%s\t%s\n' "${directory##*/}" "${cmdline}" || return 1
    fi
  done
  ((seen))
}

# The PID, user and mount namespaces of PID.
namespaces() { # PID
  local ns link
  for ns in pid user mnt; do
    link="$(readlink "/proc/$1/ns/${ns}")" || return 1
    printf '%s\t%s\n' "${ns}" "${link}"
  done
}

# Record PID's executable, environment and namespaces in processes/PID. A
# process that exits during the scan, so that its start time is gone or
# differs afterwards (a reused PID), is skipped; any other failed read fails.
record_process() { # PID
  local before after recorded=0
  before="$(start_time "$1")" || return 1
  [[ -n ${before} ]] || return 0
  mkdir "processes/$1" || return 1
  if readlink "/proc/$1/exe" >"processes/$1/exe" \
    && cat "/proc/$1/environ" >"processes/$1/environ" \
    && namespaces "$1" >"processes/$1/namespaces"; then
    recorded=1
  fi
  after="$(start_time "$1")" || return 1
  if [[ ${after} != "${before}" ]]; then
    rm -r -- "processes/$1"
    return 0
  fi
  if [[ ${recorded} -eq 0 ]]; then
    printf 'cannot read running process %s\n' "$1" >&2
    return 1
  fi
}

# --- Part (b): MountImage cases -------------------------------------------

# Every loop device with a backing file, and every device-mapper device:
#   loop NAME BACKING_FILE RESOLVED_PATH MAJOR:MINOR PARTITIONS
#   dm NAME DM_NAME DM_UUID MAJOR:MINOR SLAVES
# RESOLVED_PATH is the backing file resolved in this namespace, or "-".
devices() {
  local block name backing resolved
  for block in /sys/block/loop* /sys/block/dm-*; do
    [[ -e ${block} ]] || continue
    name="${block##*/}"
    if [[ ${name} == loop* ]]; then
      [[ -e ${block}/loop/backing_file ]] || continue
      backing="$(cat "${block}/loop/backing_file")"
      resolved="$(readlink -e -- "${backing}" || printf -- '-')"
      printf 'loop\t%s\t%s\t%s\t%s\t%s\n' "${name}" "${backing}" "${resolved}" "$(cat "${block}/dev")" \
        "$(find -H "${block}" -mindepth 1 -maxdepth 1 -name "${name}p*" -printf '%f\n' | sort | paste -sd, -)"
    else
      printf 'dm\t%s\t%s\t%s\t%s\t%s\n' "${name}" "$(cat "${block}/dm/name")" "$(cat "${block}/dm/uuid")" \
        "$(cat "${block}/dev")" "$(find "${block}/slaves" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | paste -sd, -)"
    fi
  done
}

# Read the held root's readback file through the mount: the whole file, then
# its first block alone. Each line is "<what>\t<exit status>\t<sha256 or error>".
readback() { # ROOT
  local file="$1/usr/share/pigloros/readback" digest status what
  for what in file block-0; do
    status=0
    if [[ ${what} == file ]]; then
      digest="$(sha256sum <"${file}" 2>&1)" || status=$?
    else
      digest="$(dd if="${file}" bs=4096 count=1 status=none 2>&1 | sha256sum 2>&1)" || status=$?
    fi
    if [[ ${status} -eq 0 ]]; then
      digest="${digest%% *}"
    else
      digest="${digest//[$'\t\n']/ }"
    fi
    printf '%s\t%s\t%s\n' "${what}" "${status}" "${digest}"
  done
}

# Snapshot the devices into FILE until no loop device and no device-mapper
# device remain, for at most 60 s: their removal can lag the unmount.
settled_devices() { # FILE
  for _ in $(seq 60); do
    devices >"$1"
    if [[ ! -s $1 ]]; then
      return 0
    fi
    sleep 1
  done
}

# Write to FILE the devices that are not in the snapshot BEFORE, once there are none, for at most
# DEVICE_POLLS seconds: a device a case leaked is not the next case's leak.
settled_new_devices() { # BEFORE FILE
  for _ in $(seq "${DEVICE_POLLS}"); do
    devices | awk -v before="$1" 'BEGIN { while ((getline line < before) > 0) seen[line] } !($0 in seen)' \
      >"$2"
    if [[ ! -s $2 ]]; then
      return 0
    fi
    sleep 1
  done
}

# The provider's runtime root, and the guest-tmpfs FIFO that holds the stager.
RUNTIME_ROOT=/run/pigloros
STAGE_FIFO=/run/piglor-evidence-stage
TERMINAL_QUALIFICATION_ROOT=/run/pigloros-terminal-qualification
MOUNTINFO=/proc/self/mountinfo
# The ceilings the stager takes after EXPORT_DIRECTORY for a case that is not a suite case, and
# the most it accepts (GUEST_BOUNDS in apps/pos-sandboxd/src/packaged_conformance/stage.rs): memory
# bytes, tasks, attempt watchdog ms, output bytes, work area bytes.
GUEST_CEILINGS=(134217728 256 57999 1048576 16777216)
DEVICE_POLLS=60
# How many half-seconds the stager gets to report that it staged: 600 s, because staging
# verifies the image and the first MountImage under aarch64 TCG has taken over 60 s; a case
# that never reports costs this much of the job's 345 minutes. The most bytes of one evidence
# file that the judge reads (scripts/check_provider_conformance.py MAX_EVIDENCE_BYTES).
STAGE_POLLS=1200
EVIDENCE_LIMIT=65536
# The most bytes of the case's runtime and attempt unit journal that execute-stderr keeps: the
# newest lines, which show the path that failed.
JOURNAL_LIMIT=16384
# The most bytes of the case's earliest control-exchange timing and lifecycle quarantine lines that
# execute-stderr keeps before the journal's newest lines: a flood of later lines cannot push out the first.
TIMING_LIMIT=8192
# The room that execute-stderr keeps for the stager's status line.
STATUS_LINE_LIMIT=32

# The provider's empty private runtime directories, as its startup leaves them.
provision_runtime() {
  local directory
  for directory in "${RUNTIME_ROOT}" "${RUNTIME_ROOT}/sandbox" "${RUNTIME_ROOT}/sandbox/registry" \
    "${RUNTIME_ROOT}/sandbox/attempts"; do
    mkdir -m 0700 "${directory}"
  done
}

# Run the driver on one image. It reports the activation on its first line,
# holds a mounted root while this records the live kernel state, and releases
# it when its standard input closes. Afterwards the runtime tree is recorded
# and removed: restart reconciliation is part (c).
driver_case() { # NAME IMAGE CERTIFICATE_DER DESCRIPTION
  local dir="cases/$1" fifo=/run/piglor-evidence-control control line root pid status=0 start
  mkdir -p "${dir}"
  # The image's own /adapter and its signed argument vector, which the driver
  # binds in the staged SIM1.
  printf '%s\n' "$2" "$3" "$4" "${images}/adapter" honest >"${dir}/arguments"
  provision_runtime
  devices >"${dir}/devices-before"
  # The control FIFO lives on the guest's tmpfs, not on the 9p evidence share.
  mkfifo -m 0600 "${fifo}"
  start="$(cut -d ' ' -f 1 /proc/uptime)"
  pos-sandboxd-conformance "$2" "$3" "$4" "${images}/adapter" honest <"${fifo}" >"${dir}/report" 2>"${dir}/driver-stderr" &
  pid=$!
  exec {control}>"${fifo}"
  for _ in $(seq "${STAGE_POLLS}"); do
    if [[ -s ${dir}/report ]] || ! kill -0 "${pid}" 2>/dev/null; then
      break
    fi
    sleep 0.5
  done
  # Seconds from the driver's start to its activation report, for reading
  # the TCG run against the provider's 60 s MountImage bounds.
  awk -v start="${start}" '{ printf "activation-seconds\t%.2f\n", $1 - start }' /proc/uptime >"${dir}/timing"
  line="$(head -n 1 "${dir}/report")"
  if [[ ${line} == activation$'\t'mounted$'\t'* ]]; then
    root="${line##*$'\t'}"
    devices >"${dir}/devices-held"
    cat /proc/self/mountinfo >"${dir}/mountinfo-held"
    dmsetup table >"${dir}/dm-table-held"
    readback "${root}" >"${dir}/readback"
  fi
  exec {control}>&-
  wait "${pid}" || status=$?
  rm -- "${fifo}"
  printf '%s\n' "${status}" >"${dir}/driver-status"
  settled_devices "${dir}/devices-after"
  find "${RUNTIME_ROOT}" -printf '%P\t%y\t%m\n' | sort >"${dir}/runtime-after"
  rm -rf "${RUNTIME_ROOT}"
}

# --- The composed provider runtime ------------------------------------------

# The runtime unit, started with the property set that ADR-069 R11 §5.2 gives
# the unit SystemdProviderLifecycle submits: Type=notify, NotifyAccess=main,
# ExitType=main, KillMode=control-group, Restart=no, CollectMode=
# inactive-or-failed, UMask=0077, StandardInput=null and a 30 s start bound,
# with `provider-runtime` as its one argument.
RUNTIME_UNIT=piglor-sandbox-runtime
RUNTIME_KEY_FILE=runtime-attestation.ed25519

# The runtime unit's bus object path: sd_bus_path_encode escapes `-` as `_2d` and `.` as `_2e`.
RUNTIME_UNIT_PATH=/org/freedesktop/systemd1/unit/piglor_2dsandbox_2druntime_2eservice

# The unit's credential lists, one `NAME<TAB>JSON` line each. `systemctl show` prints the
# a(say) and a(ss) credential properties as "[unprintable]", whatever they hold, so they are
# read over the bus, where busctl prints them as JSON (`{"type":...,"data":[...]}`).
runtime_credentials() {
  local property
  for property in SetCredential SetCredentialEncrypted LoadCredential LoadCredentialEncrypted \
    ImportCredential; do
    printf '%s\t' "${property}"
    # A failed call still ends its line, so the next property starts on a line of its own.
    busctl --json=short get-property org.freedesktop.systemd1 "${RUNTIME_UNIT_PATH}" \
      org.freedesktop.systemd1.Service "${property}" || printf '\n'
  done
}

# The running runtime adds and removes files in its tree, so a file that vanishes during the
# listing is skipped. A directory that vanishes before it is opened, like any other error, still
# stops the collector.
runtime_tree() {
  find "${RUNTIME_ROOT}" -ignore_readdir_race -printf '%P\t%y\t%m\n' | sort
}

# Start the runtime unit for the executable BINARY and wait for READY=1.
start_runtime() { # BINARY
  systemd-run --quiet --unit="${RUNTIME_UNIT}" --service-type=notify \
    --property=NotifyAccess=main --property=ExitType=main --property=KillMode=control-group \
    --property=Restart=no --property=TimeoutStartSec=30s \
    --property=CollectMode=inactive-or-failed --property=UMask=0077 \
    --property=StandardInput=null -- "$1" provider-runtime
}

# Capture one live kernel read and the identity used to bind it to the terminal bundle.
record_cpu_quota() { # EXECUTE_PID DIRECTORY
  local group inode quota
  while kill -0 "$1" 2>/dev/null; do
    for group in /sys/fs/cgroup/system.slice/pigloros-attempt-*.service; do
      if inode="$(stat --format='%i' "${group}" 2>/dev/null)" &&
         quota="$(cat "${group}/cpu.max" 2>/dev/null)" &&
         [[ ${quota} =~ ^[0-9]+\ [0-9]+$ ]]; then
        printf '%s\t%s\t%s\n' "${group##*/}" "${inode}" "${quota}" >"$2/cpu-max"
        return
      fi
    done
    sleep 0.05
  done
}

# Stage the installation (the stager mode of the evidence driver), start the
# composed runtime as the staged provider binary, record what the manager and
# the kernel show of it, stop it, and unstage. The stop's outcome is read from
# the unit's journal: CollectMode=inactive-or-failed unloads the unit, and its
# Result with it, as soon as it stops. The stager holds the staged
# installation until its control FIFO closes. Part (c) and the execute
# evidence run between start and stop.
# The selector's side of one SPX1 exchange with the started runtime, run as the same binary that
# staged the installation. Its report is the client's own observation (the signed outcome, the
# SPR1 ordinals, digests); the attempt unit's lines come from PID 1's journal, the only source
# of the unit's Result as systemd reports it ("Deactivated successfully" is Result=success).
# Their absence is judged by the checker, never here.
execute_case() { # DIR EXPORT_DIRECTORY STARTED_SINCE
  local main_pid attempt status=0
  local qualification="${TERMINAL_QUALIFICATION_ROOT}"
  install -d -m 0700 "${qualification}" "$1/execute-bundle"
  main_pid="$(systemctl show --property=MainPID --value "${RUNTIME_UNIT}.service")"
  local option=--qualify
  case $1 in
    daemon/signal) option=--signal-adapter ;;
    daemon/cancelled) option=--cancel ;;
    daemon/pre-release-input) option=--fail-input ;;
    daemon/provider-death) option=--provider-death ;;
  esac
  local execute_arguments=(execute "$2" "${main_pid}" "${option}")
  if [[ $1 == daemon/cpu-throttling ]]; then
    : >"$1/cpu-max"
    timeout 240 pos-sandboxd-conformance "${execute_arguments[@]}" \
      >"$1/execute-report" 2>"$1/execute-stderr" &
    local execute_pid=$!
    record_cpu_quota "${execute_pid}" "$1"
    wait "${execute_pid}" || status=$?
  else
    timeout 240 pos-sandboxd-conformance "${execute_arguments[@]}" \
      >"$1/execute-report" 2>"$1/execute-stderr" || status=$?
  fi
  printf '%s\n' "${status}" >"$1/execute-status"
  attempt="$(awk -F '\t' '$1 == "attempt" && NF == 2 { print $2 }' "$1/execute-report")"
  if [[ ${status} == 0 && ${attempt} =~ ^[0-9a-f]{32}$ && -d ${qualification}/${attempt} ]]; then
    # The 9p evidence share assigns host ownership. The verified record bytes
    # are independent of that ownership.
    cp -a --no-preserve=ownership -- "${qualification}/${attempt}/." "$1/execute-bundle/"
    rm -r -- "${qualification:?}/${attempt:?}"
  elif [[ -d ${qualification} ]]; then
    rm -rf -- "${qualification:?}"
  fi
  if [[ $1 == daemon/straggler ]]; then
    local scan=0
    orphan_processes /proc >"$1/straggler-processes" || scan=$?
    printf '%s\n' "${scan}" >"$1/straggler-scan-status"
  fi
  journalctl --sync
  # Diagnostics for an attempt that did not complete: everything the guest logged lately.
  journalctl --boot --no-pager --output=short-monotonic --lines=800 >"$1/exchange-journal"
  # Diagnostics for an attempt unit that ended before it ran the launcher (status 203/EXEC): the
  # installed provider executables as the guest sees them (numeric owner, group and mode), and
  # whatever the manager still holds of the attempt units (a failed unit stays loaded).
  {
    ls -ln /var/lib/pigloros/sandbox/providers || true
    systemctl show 'pigloros-attempt-*.service' --all \
      --property=Id,User,DynamicUser,ExecMainStatus,ExecMainCode,Result,ActiveState || true
  } >"$1/executable-diagnostics" 2>&1
  journalctl --boot --since="@$3" --no-pager --output=short-monotonic _PID=1 \
    | { grep -F 'pigloros-attempt-' || true; } >"$1/attempt-journal"
}

# The runtime unit's own journal lines from SINCE on, those of the one invocation INVOCATION when
# it is given: every start of the runtime logs its reconciliation, so a restart must not read the
# killed runtime's line.
runtime_journal() { # SINCE [INVOCATION]
  local matches=()
  if [[ -n ${2:-} ]]; then
    matches=("_SYSTEMD_INVOCATION_ID=$2")
  fi
  journalctl --boot --since="@$1" --no-pager --output=cat --unit="${RUNTIME_UNIT}.service" \
    "${matches[@]}" || true
}

# The restarted runtime reports READY before its reconciliation runs, so what it did to the dead
# provider's attempt unit is observed, not assumed: wait, bounded, until its journal (from SINCE on)
# records that reconciliation finished or ended otherwise. Everything it cleans is done by then.
# A timeout is recorded and fails the case. Reconciliation may wait up to 70 s for a recent
# activation, so the bound is 150 s.
wait_for_recovery() { # SINCE [INVOCATION]
  local attempts="${RECOVERY_WAIT_ATTEMPTS:-300}" log
  while ((attempts-- > 0)); do
    log="$(runtime_journal "$1" "${2:-}")"
    if grep -Eq '^pos-sandboxd: restart reconciliation (finished|failed|could not start)' <<<"${log}"; then
      return 0
    fi
    sleep "${RECOVERY_WAIT_STEP:-0.5}"
  done
  return 1
}

recover_fixture_runtime() { # DIR BINARY
  local attempt status=0 reconciled=0 name since
  attempt="$(awk -F '\t' '$1 == "attempt" && NF == 2 { print $2 }' "$1/execute-report")"
  : >"$1/recovery-unit"
  : >"$1/recovery-cgroup"
  : >"$1/recovery-mounts"
  : >"$1/recovery-attempt-files"
  pos-sandboxd-conformance recover-endpoints 2>"$1/recovery-stderr" || status=$?
  since="$(date +%s)"
  if [[ $status == 0 ]]; then
    start_runtime "$2" 2>>"$1/recovery-stderr" || status=$?
  fi
  if [[ $status == 0 ]]; then
    wait_for_recovery "${since}" || reconciled=1
  fi
  printf '%s\n' "${status}" >"$1/recovery-status"
  printf '%s\n' "${reconciled}" >"$1/recovery-reconcile"
  systemctl show "${RUNTIME_UNIT}.service" --property=MainPID,ActiveState,SubState,Result \
    >"$1/recovery-state"
  if [[ ${attempt} =~ ^[0-9a-f]{32}$ ]]; then
    name="pigloros-attempt-${attempt}.service"
    systemctl list-units --all --type=service --no-legend --plain --full "${name}" >"$1/recovery-unit"
    if [[ -e /sys/fs/cgroup/system.slice/${name} ]]; then
      stat --format='%i' "/sys/fs/cgroup/system.slice/${name}" >"$1/recovery-cgroup" || true
    fi
    findmnt --raw --noheadings --output TARGET,FSTYPE \
      | awk -v root="${RUNTIME_ROOT}/sandbox/attempts/${attempt}" \
        '$1 == root || index($1, root "/") == 1' >"$1/recovery-mounts"
    if [[ -e ${RUNTIME_ROOT}/sandbox/attempts/${attempt} ]]; then
      find "${RUNTIME_ROOT}/sandbox/attempts/${attempt}" -printf '%p\n' >"$1/recovery-attempt-files" || true
    fi
  fi
}

# The directory of the stager export, removed on every way out of the script (a failing command
# stops it with errexit before the removal at the end of the case).
exports=""
remove_exports() {
  if [[ -n ${exports} ]]; then
    rm -rf -- "${exports}"
  fi
}
trap remove_exports EXIT

# The first describe of the running provider: its runtime-signed SDY1 and the SPM1 it was
# admitted from, as raw files next to the case's other records. Both files are empty when the
# describe did not capture them; the checker judges the status and the bytes.
capture_describe() { # DIRECTORY EXPORTS MAIN_PID
  local status=0
  : >"$1/sdy1"
  : >"$1/spm1"
  pos-sandboxd-conformance describe "$2" "$3" </dev/null >"$1/describe-report" 2>"$1/describe-stderr" \
    || status=$?
  printf '%s\n' "${status}" >"$1/describe-status"
  if [[ ${status} -eq 0 ]]; then
    cp -- "$2/sdy1" "$2/spm1" "$1/" || true
  fi
  local file
  for file in sdy1 spm1 describe-report describe-stderr; do
    cap_evidence "$1/${file}"
  done
}

daemon_case() { # NAME IMAGE CERTIFICATE_DER DESCRIPTION ADAPTER_ARGS...
  local dir="daemon/$1" image="$2" certificate="$3" description="$4"
  local fifo="${STAGE_FIFO}" control line binary pid started_since status=0 start=0 stop=0
  shift 4
  mkdir -p "${dir}"
  # The fallback-tunnel sysctl the runtime starts under: it refuses step 7 below 1.
  cat "${FB_TUNNELS_SYSCTL}" >"${dir}/fb-tunnels-sysctl"
  # The provider executable the stager installs: its digest, and its program
  # headers, which show a loadable statically linked ELF file (no INTERP).
  sha256sum "${launcher}" >"${dir}/launcher-sha256"
  readelf -hldW "${launcher}" >"${dir}/launcher-program-headers"
  : >"${dir}/start-stderr"
  # Every case runs the same attempt identity, so a unit an earlier case left behind would make this
  # case's start collide with it: the listing is evidence the checker requires empty, and only then
  # is the leftover ended so that this case can start.
  systemctl list-units --all --no-legend --plain 'pigloros-attempt-*.service' >"${dir}/leftover-units" || true
  systemctl kill --kill-whom=all --signal=SIGKILL 'pigloros-attempt-*.service' || true
  for _ in $(seq 1 50); do
    [[ -z "$(systemctl list-units --no-legend --plain --state=active,activating,deactivating 'pigloros-attempt-*.service')" ]] && break
    sleep 0.2
  done
  systemctl reset-failed 'pigloros-attempt-*.service' || true
  provision_runtime
  # The control FIFO lives on the guest's tmpfs, not on the 9p evidence share.
  mkfifo -m 0600 "${fifo}"
  # The stager writes the selector's side of the staged execution (SPX1, EVR1, EAI1) here.
  exports="$(mktemp -d)"
  pos-sandboxd-conformance stage "${image}" "${certificate}" "${description}" "${images}/adapter" \
    "${spi1}" "${RUNTIME_KEY_FILE}" "${launcher}" "${exports}" "${GUEST_CEILINGS[@]}" "$@" \
    <"${fifo}" >"${dir}/stage-report" 2>"${dir}/stage-stderr" &
  pid=$!
  exec {control}>"${fifo}"
  for _ in $(seq "${STAGE_POLLS}"); do
    if [[ -s ${dir}/stage-report ]] || ! kill -0 "${pid}" 2>/dev/null; then
      break
    fi
    sleep 0.5
  done
  line="$(head -n 1 "${dir}/stage-report")"
  if [[ ${line} == staged$'\t'* ]]; then
    binary="${line#*$'\t'}"
    # The installed copy is byte for byte the launcher the guest built.
    sha256sum "${binary}" >"${dir}/provider-sha256"
    started_since="$(date +%s.%6N)"
    start_runtime "${binary}" 2>"${dir}/start-stderr" || start=$?
    # A start failure (timeout, notify protocol, exec) may not be printed by
    # systemd-run (not verified), so record the unit's state and journal right
    # after the start.
    systemctl show "${RUNTIME_UNIT}.service" --property=ActiveState,SubState,Result,ExecMainStatus \
      >"${dir}/start-state"
    journalctl --sync
    journalctl --boot --since="@${started_since}" --no-pager --output=short-monotonic --unit="${RUNTIME_UNIT}.service" \
      >"${dir}/start-journal"
    systemctl show "${RUNTIME_UNIT}.service" \
      --property=Id,ActiveState,SubState,MainPID,Type,NotifyAccess,ExitType,KillMode,Restart,CollectMode,UMask,StandardInput,TimeoutStartUSec,RuntimeMaxUSec,Environment,EnvironmentFiles,PassEnvironment,Sockets,OpenFile,ExtraFileDescriptors,ExecStart \
      >"${dir}/runtime-properties"
    # A failing busctl leaves a partial line the checker refuses by name (the function ends the
    # line itself), and does not stop the collector before it writes the stop status and the log.
    runtime_credentials >"${dir}/runtime-credentials"
    readlink "/proc/$(systemctl show --property=MainPID --value "${RUNTIME_UNIT}.service")/exe" >"${dir}/runtime-exe" || true
    runtime_tree >"${dir}/runtime-tree"
    if [[ ${dir} == daemon/start ]]; then
      capture_describe "${dir}" "${exports}" "$(systemctl show --property=MainPID --value "${RUNTIME_UNIT}.service")"
    fi
    execute_case "${dir}" "${exports}" "${started_since}"
    if [[ ${dir} == daemon/provider-death ]]; then
      recover_fixture_runtime "${dir}" "${binary}"
    fi
    systemctl stop "${RUNTIME_UNIT}.service" || stop=$?
    # PID 1's stop lines may not have reached the journal yet.
    journalctl --sync
    journalctl --boot --since="@${started_since}" --no-pager --output=short-monotonic --unit="${RUNTIME_UNIT}.service" >"${dir}/runtime-log"
  fi
  printf '%s\n' "${start}" >"${dir}/start-status"
  printf '%s\n' "${stop}" >"${dir}/stop-status"
  exec {control}>&-
  wait "${pid}" || status=$?
  rm -- "${fifo}"
  rm -rf -- "${exports}"
  exports=""
  printf '%s\n' "${status}" >"${dir}/stage-status"
  # A mount that outlives the runtime (an attempt root that was not detached) is evidence of its
  # own; it is recorded, then detached so that the removal below, and the later cases, can run.
  # The checker requires both files to be empty: a leak is a failure, and a detach that fails
  # is recorded, not swallowed.
  findmnt --raw --noheadings --output TARGET,FSTYPE \
    | awk -v root="${RUNTIME_ROOT}" '$1 == root || index($1, root "/") == 1' >"${dir}/leftover-mounts"
  : >"${dir}/leftover-umount-failures"
  LC_ALL=C sort -r "${dir}/leftover-mounts" | while read -r target _; do
    umount --lazy "${target}" || printf '%s\n' "${target}" >>"${dir}/leftover-umount-failures"
  done
  rm -rf "${RUNTIME_ROOT}"
}

# --- The provider conformance cases ---------------------------------

# The mount points of the runtime root itself and of everything below it, not of a sibling that
# only shares its prefix.
# mountinfo writes a space, tab, newline and backslash of a path as \040, \011, \012 and \134.
# The text is decoded once, byte for byte (the C locale keeps sprintf %c to one byte), and a
# decoded newline becomes a space, so that one mount stays one line.
runtime_mounts() {
  LC_ALL=C awk -v root="${RUNTIME_ROOT}" '
    function unescape(text,   out, code) {
      while (match(text, /\\[0-7][0-7][0-7]/)) {
        code = substr(text, RSTART + 1, 1) * 64 + substr(text, RSTART + 2, 1) * 8 \
          + substr(text, RSTART + 3, 1)
        out = out substr(text, 1, RSTART - 1) (code == 10 ? " " : sprintf("%c", code))
        text = substr(text, RSTART + RLENGTH)
      }
      return out text
    }
    { path = unescape($5) }
    path == root || index(path, root "/") == 1 { print path }
  ' "${MOUNTINFO}"
}

# Stop every attempt unit that is still loaded, then detach every mount under the runtime root,
# deepest first, so that the root can be removed and the next case, which reuses the attempt
# names, starts clean. What the provider leaked is already on record in `leftovers`.
release_runtime_mounts() {
  local mount
  timeout 30 systemctl stop 'pigloros-attempt-*' 2>/dev/null || true
  systemctl reset-failed 'pigloros-attempt-*' 2>/dev/null || true
  while read -r mount; do
    umount --lazy -- "${mount}" || true
  done < <(runtime_mounts | sort -r)
}

# Remove the runtime root after the case. A mount that is still there makes the removal fail,
# which is never a reason to stop the collector: provider_case skips a case whose root is left.
clear_runtime_root() {
  release_runtime_mounts
  rm -rf --one-file-system "${RUNTIME_ROOT}" || true
}

# The resources the case left behind, written to FILE as the judge reads them
# (scripts/check_provider_conformance.py): the row `clean`, or one
# `leak<TAB>KIND<TAB>DETAIL` row each for a loop or device-mapper device or a
# mount under the runtime root (mount), a loaded attempt unit (unit) and an
# attempt cgroup (cgroup). Called once the runtime is stopped and unstaged. Devices are those
# that are not in the snapshot DEVICES_BEFORE taken when the case began.
record_leftovers() { # FILE DEVICES_BEFORE
  local devices found walk
  devices="$(mktemp)"
  found="$(mktemp)"
  walk="$(mktemp)"
  settled_new_devices "$2" "${devices}"
  # A directory that vanishes during the walk makes find exit non-zero after it printed what it
  # found: those rows are still leaks. A walk that fails before it printed anything proves no
  # absence, so it is recorded as a leak the judge fails, never as `clean`.
  find /sys/fs/cgroup -name 'pigloros-attempt-*' -printf '%P\n' >"${walk}" 2>/dev/null \
    || [[ -s ${walk} ]] || printf 'cgroup-walk-failed\n' >"${walk}"
  {
    # A blank line names no resource, and a row without a detail is malformed to the judge.
    awk 'NF { gsub(/\t/, " "); print "leak\tmount\t" $0 }' "${devices}"
    runtime_mounts | awk 'NF { gsub(/\t/, " "); print "leak\tmount\t" $0 }'
    systemctl list-units --all --plain --no-legend --no-pager 'pigloros-attempt-*' \
      | awk 'NF { print "leak\tunit\t" $1 }'
    awk 'NF { print "leak\tcgroup\t" $0 }' "${walk}"
  } >"${found}"
  if [[ -s ${found} ]]; then
    head -n 200 "${found}" >"$1"
  else
    printf 'clean\n' >"$1"
  fi
  rm -- "${devices}" "${found}" "${walk}"
}

# Keep at most EVIDENCE_LIMIT bytes of FILE. The judge reads execute-report whole, so it must fit;
# it only checks that execute-stderr is a plain file, and that one exceeds the limit by the
# stager's status line, which is appended after the cut.
cap_evidence() { # FILE [LIMIT]
  head -c "${2:-${EVIDENCE_LIMIT}}" "$1" >"$1.cap"
  mv -- "$1.cap" "$1"
}

# A case that cannot start because the runtime root is still there: no report (the judge fails
# it as no evidence), and a leak row that says why.
skip_provider_case() { # DIR
  printf 'the runtime root %s could not be removed after the previous case: case skipped\n' \
    "${RUNTIME_ROOT}" >"$1/execute-stderr"
  printf 'leak\tmount\truntime-root-not-removed\n' >"$1/leftovers"
}

# The driver option of a case that delivers an act, then the stager option that gives it a refused
# installation when its provider admission is refused before any provider starts (a case that
# runs no runtime). Nothing for any other case.
case_options() { # ID
  case $1 in
    cancel-before-release) printf '%s\n' --cancel-before-release ;;
    cancel-while-running) printf '%s\n' --cancel-running ;;
    revoked-while-running) printf '%s\n' --revoke-running ;;
    broker-crash-recovery) printf '%s\n' --broker-kill ;;
    revoked-before-admission) printf '%s\t%s\n' --revoked-admission "--revoked-reviewer-key=${FIXTURE_REVIEWER_KEY}" ;;
    missing-host-feature) printf '%s\t%s\n' --missing-host-feature --host-feature-failed ;;
  esac
}

# Move the act rows a driver appended to the report into the case's own act-report, so that the
# report keeps only the rows of the exchange. No act row leaves no act-report.
split_act_report() { # DIR
  awk -F '\t' '$1 == "act" || $1 == "sca1" || $1 == "broker" || $1 == "revoke"' "$1/execute-report" >"$1/act-report"
  awk -F '\t' '$1 != "act" && $1 != "sca1" && $1 != "broker" && $1 != "revoke"' "$1/execute-report" >"$1/execute-report.rows"
  mv -- "$1/execute-report.rows" "$1/execute-report"
  [[ -s $1/act-report ]] || rm -- "$1/act-report"
}

# Restart the runtime that a broker-kill case killed. Its act-report gets the row `broker restarted`
# only when the restarted runtime's reconciliation finished, not when it merely ended.
restart_broker() { # DIR BINARY
  local status=0 since invocation="" log
  pos-sandboxd-conformance recover-endpoints 2>>"$1/execute-stderr" || status=$?
  since="$(date +%s.%6N)"
  if [[ ${status} -eq 0 ]]; then
    start_runtime "$2" 2>>"$1/execute-stderr" || status=$?
  fi
  if [[ ${status} -eq 0 ]]; then
    invocation="$(systemctl show --property=InvocationID --value "${RUNTIME_UNIT}.service")"
    [[ -n ${invocation} ]] || status=1
  fi
  if [[ ${status} -eq 0 ]]; then
    wait_for_recovery "${since}" "${invocation}" || status=1
  fi
  log="$(runtime_journal "${since}" "${invocation}")"
  if [[ ${status} -eq 0 ]] && grep -Eq '^pos-sandboxd: restart reconciliation finished' <<<"${log}"; then
    printf 'broker\trestarted\n' >>"$1/act-report"
  fi
}

# Split the rows of a concurrent run into the evidence of each attempt. A row of attempt N is led by
# N: its `interval` row goes to attempt-N/interval and every other row to attempt-N/execute-report.
# The judge's limit applies to each file, so the combined report is only bounded to ATTEMPTS limits
# before awk reads it, and each split file is then capped on its own. A row that no attempt owns, or
# a driver that failed, leaves the attempts without evidence, which the judge fails.
split_attempts() { # DIR ATTEMPTS DRIVER_STATUS
  local number file
  cap_evidence "$1/execute-report" $((EVIDENCE_LIMIT * $2))
  for number in $(seq "$2"); do
    mkdir -p "$1/attempt-${number}"
  done
  if [[ $3 -eq 0 ]]; then
    awk -F '\t' -v dir="$1" -v count="$2" '
      $1 ~ /^[1-9][0-9]*$/ && $1 + 0 <= count {
        row = $0
        sub(/^[0-9]+\t/, "", row)
        print row >>(dir "/attempt-" $1 "/" ($2 == "interval" ? "interval" : "execute-report"))
        next
      }
      { stray = 1 }
      END { exit stray }
    ' "$1/execute-report" || rm -f -- "$1"/attempt-*/execute-report "$1"/attempt-*/interval
    for file in "$1"/attempt-*/execute-report "$1"/attempt-*/interval; do
      [[ ! -e ${file} ]] || cap_evidence "${file}"
    done
  fi
  rm -- "$1/execute-report"
}

# The manager's own journal of the attempt units from SINCE on, which the judge sweeps to see the
# attempts running at once: the client's intervals span each exchange, transport included.
record_live_attempts() { # DIR SINCE
  journalctl --sync || true
  { journalctl --boot --since="@$2" --no-pager --output=short-monotonic _PID=1 \
    | { grep -F 'pigloros-attempt-' || true; } >"$1/live"; } 2>>"$1/execute-stderr" || true
  cap_evidence "$1/live"
}

# The judge reads no diagnostic file beside the attempts of a concurrent case: the guest's own
# diagnostics of the whole case are kept with the first attempt.
keep_diagnostics_with_first_attempt() { # DIR
  local name
  mkdir -p "$1/attempt-1"
  for name in execute-stderr execute-status runtime-output; do
    if [[ -e $1/${name} ]]; then
      mv -- "$1/${name}" "$1/attempt-1/${name}"
    fi
  done
}

# One single-execute, control or admission case of the provider conformance suite: stage the
# installation with the case's own ceilings as the attempt limits and its arguments for the
# adapter, start the composed runtime as the staged binary, run the selector's one `execute`
# exchange, then stop and unstage. A case whose admission is refused stages a refused installation
# and starts no runtime. Everything is raw output under provider-cases/ID (execute-report,
# execute-stderr, execute-status, timings, leftovers, and act-report for a control or admission
# case); the judge owns every verdict.
provider_case() { # ID MEMORY TASKS WATCHDOG_MS OUTPUT_BYTES WORK_BYTES ATTEMPTS ARGUMENT...
  local ceilings=("${@:2:5}") attempts="$7" arguments=("${@:8}")
  local dir="provider-cases/$1" fifo="${STAGE_FIFO}" report exports control line pid main_pid
  local status=0 execute=0 start since before began option defect concurrent="" binary driver_runs=0
  # The id names a directory, and the judge refuses any other name.
  if [[ ! $1 =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
    printf 'provider_case: %q is not a case id\n' "$1" >&2
    return 1
  fi
  mkdir -p "${dir}"
  began="$(date +%s.%6N)"
  IFS=$'\t' read -r option defect < <(case_options "$1") || true
  # A case of several attempts runs them all against one runtime: each attempt gets its own export
  # directory, and the driver runs them at once.
  if [[ ${attempts} -gt 1 ]]; then
    concurrent="--concurrent=${attempts}"
    option="${concurrent}"
  fi
  # provision_runtime is a plain mkdir: a root the last case left would stop the collector. Clear
  # it again first (a mount may have gone since), and skip the case only if it is still there.
  if [[ -e ${RUNTIME_ROOT} ]]; then
    clear_runtime_root
  fi
  if [[ -e ${RUNTIME_ROOT} ]]; then
    skip_provider_case "${dir}"
    return 0
  fi
  before="$(mktemp)"
  devices >"${before}"
  provision_runtime
  # Every case admits the same attempt, and the provider exports its records under a directory
  # named after it, which it refuses to create twice.
  rm -rf -- "${TERMINAL_QUALIFICATION_ROOT:?}"
  install -d -m 0700 "${TERMINAL_QUALIFICATION_ROOT}"
  # The control FIFO lives on the guest's tmpfs, not on the 9p evidence share.
  mkfifo -m 0600 "${fifo}"
  exports="$(mktemp -d)"
  report="$(mktemp)"
  pos-sandboxd-conformance stage "${images}/positive.raw" "${images}/positive.der" \
    "$(cat "${images}/positive.description")" "${images}/adapter" "${spi1}" "${RUNTIME_KEY_FILE}" \
    "${launcher}" "${exports}" "${ceilings[@]}" ${concurrent:+"${concurrent}"} ${defect:+"${defect}"} \
    "${arguments[@]}" <"${fifo}" >"${report}" \
    2>"${dir}/execute-stderr" &
  pid=$!
  exec {control}>"${fifo}"
  for _ in $(seq "${STAGE_POLLS}"); do
    if [[ -s ${report} ]] || ! kill -0 "${pid}" 2>/dev/null; then
      break
    fi
    sleep 0.5
  done
  # A stager that never reported (wedged before it read its control input) must not hold the wait.
  if [[ ! -s ${report} ]]; then
    kill -KILL "${pid}" 2>/dev/null || true
  fi
  line="$(head -n 1 "${report}")"
  main_pid=1
  if [[ ${line} == staged$'\t'* ]]; then
    binary="${line#*$'\t'}"
    if [[ -n ${defect} ]]; then
      driver_runs=1
    elif start_runtime "${binary}" 2>>"${dir}/execute-stderr"; then
      driver_runs=1
      main_pid="$(systemctl show --property=MainPID --value "${RUNTIME_UNIT}.service")"
    fi
  fi
  if [[ ${driver_runs} -eq 1 ]]; then
    start="$(cut -d ' ' -f 1 /proc/uptime)"
    since="$(date +%s.%6N)"
    # The exchange's own deadline bounds it; this only keeps a hung driver from hanging the guest.
    # The driver prints its report only after the whole exchange (execute.rs builds every line
    # first), so a driver the timeout kills leaves an empty report, which the judge fails; the
    # status explains it and is not judged.
    timeout 900 pos-sandboxd-conformance execute "${exports}" "${main_pid}" ${option:+"${option}"} \
      >"${dir}/execute-report" 2>>"${dir}/execute-stderr" || execute=$?
    awk -v start="${start}" '{ printf "execute-seconds\t%.2f\n", $1 - start }' /proc/uptime >"${dir}/timings"
    printf '%s\n' "${execute}" >"${dir}/execute-status"
    if [[ -n ${concurrent} ]]; then
      split_attempts "${dir}" "${attempts}" "${execute}"
      record_live_attempts "${dir}" "${since}"
    else
      cap_evidence "${dir}/execute-report"
      if [[ -n ${option} && ${execute} -eq 0 ]]; then
        split_act_report "${dir}"
      fi
      if [[ ${option} == --broker-kill && -e ${dir}/act-report ]]; then
        restart_broker "${dir}" "${binary}"
      fi
    fi
  fi
  # A stop that fails leaves its trace in the unit's own state, which the leftovers read.
  systemctl stop "${RUNTIME_UNIT}.service" 2>>"${dir}/execute-stderr" || true
  exec {control}>&-
  wait "${pid}" || status=$?
  # What the runtime and attempt units said, to read a case that ended before it ran (the judge
  # reads none of this file). A noisy stderr is cut first, so that it cannot push out the newest
  # journal lines or the stager's status line.
  # The extra 1 is the newline that ends a cut last line.
  cap_evidence "${dir}/execute-stderr" $((EVIDENCE_LIMIT - TIMING_LIMIT - JOURNAL_LIMIT - STATUS_LINE_LIMIT - 1))
  journalctl --sync || true
  # A cut noisy stderr may end mid-line: start the next block on a line of its own.
  if [[ -n $(tail -c 1 "${dir}/execute-stderr") ]]; then
    printf '\n' >>"${dir}/execute-stderr"
  fi
  # Only the runtime unit's own lines count as timing lines: another unit cannot forge them. awk
  # reads the whole journal, so no upstream stage dies of a closed pipe, counts bytes (LC_ALL=C)
  # and keeps whole lines only.
  timing="$({ journalctl --boot --since="@${began}" --no-pager --output=short-monotonic \
    --unit="${RUNTIME_UNIT}.service" || true; } \
    | LC_ALL=C awk -v limit="${TIMING_LIMIT}" '
      /^\[ *[0-9]+\.[0-9]+\] [^ ]+ [^ :]+(\[[0-9]+\])?: (control-exchange timing|lifecycle quarantine):/ && !full {
        if (count < 64 && bytes + length($0) + 1 <= limit) { print; count++; bytes += length($0) + 1 } else { full = 1 }
      }')"
  if [[ -n ${timing} ]]; then
    printf '%s\n' "${timing}" >>"${dir}/execute-stderr"
  fi
  # The tail leaves out the lines the timing block already holds.
  { journalctl --boot --since="@${began}" --no-pager --output=short-monotonic \
    --unit="${RUNTIME_UNIT}.service" --unit='pigloros-attempt-*' || true; } \
    | tail -n 300 \
    | { if [[ -n ${timing} ]]; then grep -vxFf <(printf '%s\n' "${timing}") || true; else cat; fi; } \
    | tail -c "${JOURNAL_LIMIT}" >>"${dir}/execute-stderr"
  # The newest stdout and stderr of the runtime and attempt units.
  { journalctl --boot --since="@${began}" --no-pager --output=cat _TRANSPORT=stdout \
    --unit="${RUNTIME_UNIT}.service" --unit='pigloros-attempt-*' || true; } \
    | tail -n 2000 | tail -c "${EVIDENCE_LIMIT}" >"${dir}/runtime-output"
  printf 'stager exit status %s\n' "${status}" >>"${dir}/execute-stderr"
  rm -- "${fifo}"
  if [[ -n ${concurrent} ]]; then
    keep_diagnostics_with_first_attempt "${dir}"
  fi
  record_leftovers "${dir}/leftovers" "${before}"
  rm -rf -- "${exports}" "${report}" "${before}"
  clear_runtime_root
}

# One raw MountImage call with the provider's exact parameters, so that the
# reply mountfsd sends is recorded verbatim. varlinkctl exits with the reply,
# closing the returned mount descriptor; the devices must then go away.
mountfsd_reply_case() { # IMAGE
  local dir=cases/mountfsd-reply image=/run/piglor-evidence-image.raw status=0 fd start
  mkdir -p "${dir}"
  cp -- "$1" "${image}"
  devices >"${dir}/devices-before"
  # Pass a read-only descriptor, as the provider does, not a path.
  exec {fd}<"${image}"
  start="$(cut -d ' ' -f 1 /proc/uptime)"
  # varlinkctl's own default timeout is shorter than this cold first call
  # under aarch64 TCG (run 43903782177); its duration is recorded instead.
  varlinkctl call --timeout=600 --push-fd="${fd}" /run/systemd/io.systemd.MountFileSystem \
    io.systemd.MountFileSystem.MountImage \
    '{"imageFileDescriptor":0,"readOnly":true,"growFileSystems":false,"imagePolicy":"root=signed+erofs:=absent","relaxExtensionReleaseChecks":false,"veritySharing":false,"allowInteractiveAuthentication":false}' \
    >"${dir}/reply" 2>"${dir}/stderr" || status=$?
  awk -v start="${start}" '{ printf "mountimage-seconds\t%.2f\n", $1 - start }' /proc/uptime >"${dir}/timing"
  exec {fd}<&-
  printf '%s\n' "${status}" >"${dir}/status"
  settled_devices "${dir}/devices-after"
  rm -- "${image}"
}

# --- ADR-069 R14: the network a PrivateNetwork= unit gets -----------------

# The sysctl behind "net.core.fb_tunnels_only_for_init_net".
FB_TUNNELS_SYSCTL=/proc/sys/net/core/fb_tunnels_only_for_init_net

# What a unit sees of its network, as raw `ip` output, written under DIR.
network_probe() { # DIR
  readlink /proc/self/ns/net >"$1/netns"
  ip -o link show >"$1/links"
  ip -o addr show >"$1/addrs"
  ip -4 route show table all >"$1/routes4"
  ip -6 route show table all >"$1/routes6"
}

# One transient PrivateNetwork=yes unit's network with the sysctl set to VALUE.
# The kernel reads the sysctl when it creates a network namespace, so each
# value governs the next unit. The unit runs with this script's PATH for `ip`
# and with this script's own bash (${BASH}): a NixOS unit's default PATH holds
# no bash, so `systemd-run bash` fails to find it. `stderr` holds systemd-run's
# client-side errors (an executable that is not found, a bus error) and the
# unit's own standard error. A start-job or unit failure that systemd-run does
# not print can leave `stderr` empty: look in the unit's `journal` then.
# (--quiet suppresses informational output; whether it also hides
# a start-job failure is not verified here.)
network_case() { # NAME VALUE
  local dir="network/$1" status=0
  mkdir -p "${dir}"
  printf '%s\n' "$2" >"${FB_TUNNELS_SYSCTL}"
  cat "${FB_TUNNELS_SYSCTL}" >"${dir}/sysctl"
  systemd-run --quiet --unit="piglor-network-$1" --wait --collect --pipe \
    --property=PrivateNetwork=yes --setenv=PATH \
    "${BASH}" -c "set -o errexit; $(declare -f network_probe); network_probe \"\$1\"" probe \
    "${PWD}/${dir}" 2>"${dir}/stderr" || status=$?
  journalctl --boot --no-pager --output=short-monotonic --unit="piglor-network-$1.service" \
    >"${dir}/journal" || true
  printf '%s\n' "${status}" >"${dir}/status"
}

# The network the guest booted with: the fallback-tunnel sysctl, the init network
# namespace and its links (the fallback tunnel devices the loaded modules create), and
# the loaded modules. A missing sysctl file stops the collector.
record_boot_network() {
  mkdir network
  cat "${FB_TUNNELS_SYSCTL}" >network/boot-sysctl
  readlink /proc/1/ns/net >network/init-netns
  ip -o link show >network/init-links
  cat /proc/modules >network/modules
}

# Put the sysctl back to the value recorded at boot in network/boot-sysctl,
# so later cases run as the package ships.
restore_fb_tunnels() {
  cat network/boot-sysctl >"${FB_TUNNELS_SYSCTL}"
}

# A directory descriptor of a task's /proc entry must stop resolving names once the task is
# reaped. FILE gets one row per read through the descriptor, `live` while the task runs and
# `reaped` after it was killed and waited for: the read's exit status, then its output or the
# error it printed, tabs and newlines flattened.
proc_directory_probe() { # FILE
  local pid fd live reaped live_status=0 reaped_status=0
  sleep 600 &
  pid=$!
  exec {fd}<"/proc/${pid}"
  live="$(cat "/proc/self/fd/${fd}/comm" 2>&1)" || live_status=$?
  kill -KILL "${pid}" 2>/dev/null || true
  { wait "${pid}" || true; } 2>/dev/null
  reaped="$(cat "/proc/self/fd/${fd}/comm" 2>&1)" || reaped_status=$?
  exec {fd}<&-
  printf 'live\t%s\t%s\nreaped\t%s\t%s\n' "${live_status}" "${live//[$'\t\n']/ }" \
    "${reaped_status}" "${reaped//[$'\t\n']/ }" >"$1"
}

# scripts/test_qemu_closure_evidence_producer.py sources the functions above.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
  return 0
fi

out="$1"
mkdir -p "$out"
cd "$out"

# Package and kernel identity, including this collector's own store path.
readlink -f "$0" >collector
uname -m >uname-machine
uname -r >uname-release
systemctl --version >systemctl-version
readlink -f /run/current-system >current-system
readlink -f /run/booted-system >booted-system
readlink -f /run/booted-system/kernel >booted-kernel
systemd_package="$(readlink -f /run/current-system/systemd)"
printf '%s\n' "${systemd_package}" >systemd-package
# systemd-detect-virt exits 1 when it prints "none".
systemd-detect-virt --vm >detect-virt-vm || true
systemd-detect-virt --container >detect-virt-container || true
for marker in /run/systemd/container /run/host/container-manager; do
  if [[ -e ${marker} || -L ${marker} ]]; then
    printf '%s\tpresent\n' "${marker}"
  else
    printf '%s\tabsent\n' "${marker}"
  fi
done >container-markers

# Boot nonce, and the guest's disks and overlays (ADR-069 R13 §4).
cat /proc/sys/kernel/random/boot_id >boot-id
cat /proc/self/mountinfo >mountinfo

# Kernel command line, configuration and log.
cat /proc/cmdline >proc-cmdline
zcat /proc/config.gz >kernel-config
journalctl --dmesg --boot --no-pager --output=cat >kernel-log

# .builtin_trusted_keys: /proc/keys gives its serial; keyctl lists and
# describes every member. Its name is not published for lookup by name.
cat /proc/keys >proc-keys
mapfile -t keyrings < <(awk '$8 == "keyring" && $9 == ".builtin_trusted_keys:" { print $1 }' proc-keys)
if [[ ${#keyrings[@]} -ne 1 ]]; then
  printf 'expected one .builtin_trusted_keys keyring, found %s\n' "${#keyrings[@]}" >&2
  exit 1
fi
keyring="$((16#${keyrings[0]}))"
read -r -a members <<<"$(keyctl rlist "${keyring}")"
{
  printf '%s\t%s\n' "${keyring}" "$(keyctl rdescribe "${keyring}")"
  for member in "${members[@]}"; do
    printf '%s\t%s\n' "${member}" "$(keyctl rdescribe "${member}")"
  done
} >builtin-trusted-keys

# Every verity.d directory systemd consults: CONF_PATHS_NULSTR, extended by
# the nixpkgs 0003-add-rootprefix-to-lookup-dir-paths patch with PREFIX/lib.
for dir in /etc/verity.d /run/verity.d /usr/local/lib/verity.d /usr/lib/verity.d \
  "${systemd_package}/lib/verity.d"; do
  if [[ -e ${dir} || -L ${dir} ]]; then
    printf '%s\t%s\n' "${dir}" "$(stat -c %F "${dir}")"
    find "${dir}" -mindepth 1 -printf '%p\t%y\n'
  else
    printf '%s\tabsent\n' "${dir}"
  fi
done >verity-d

# mountfsd: units, drop-ins, unit and manager environment, and every process
# of the started service (the daemon and its fixed workers).
systemctl start systemd-mountfsd.service
systemctl cat systemd-mountfsd.service systemd-mountfsd.socket >mountfsd-units
systemctl show systemd-mountfsd.service \
  --property=Id,ActiveState,SubState,MainPID,ControlGroup,FragmentPath,DropInPaths,ExecStart,Environment,EnvironmentFiles,PassEnvironment,UnsetEnvironment \
  >mountfsd-service-properties
systemctl show systemd-mountfsd.socket \
  --property=Id,ActiveState,SubState,FragmentPath,DropInPaths,Listen \
  >mountfsd-socket-properties
systemctl show-environment >manager-environment
control_group="$(systemctl show --property=ControlGroup --value systemd-mountfsd.service)"
for _ in $(seq 60); do
  workers=0
  while read -r pid; do
    if [[ "$(readlink "/proc/${pid}/exe")" == */systemd-mountwork ]]; then
      workers=$((workers + 1))
    fi
  done <"/sys/fs/cgroup${control_group}/cgroup.procs"
  if [[ ${workers} -gt 0 ]]; then
    break
  fi
  sleep 1
done
mkdir processes
while read -r pid; do
  record_process "${pid}"
done <"/sys/fs/cgroup${control_group}/cgroup.procs"
namespaces 1 >pid1-namespaces

# Part (b). The positive image is signed by the key the kernel trusts; the
# tampered one has one data byte flipped after signing; the wrong-key image is
# signed by a key no kernel trusts, first alone and then with that key's
# certificate in /run/verity.d, which only userspace verification would read.
images="${PIGLOR_EVIDENCE_IMAGES:?}"
# The canonical SPI1 file of the staged provider installation.
spi1="${PIGLOR_EVIDENCE_SPI1:?}"
# The provider executable: the static pos-sandboxd the stager installs.
launcher="${PIGLOR_EVIDENCE_LAUNCHER:?}"
# One row per single-execute provider conformance case, written from the committed vector:
# ID, the five ceilings (memory, tasks, watchdog ms, output, work), the attempts and the adapter
# arguments.
provider_cases="${PIGLOR_EVIDENCE_PROVIDER_CASES:?}"
FIXTURE_REVIEWER_KEY="${PIGLOR_EVIDENCE_FIXTURE_REVIEWER_KEY:?}"
mkdir cases
# The raw call runs first. Its first MountImage also loads what mountfsd's
# probing needs, which under aarch64 TCG took longer than the provider's 60 s
# bound (run 43854451008). So the driver cases measure warm activations only;
# the cold call's duration is recorded in its timing file.
mountfsd_reply_case "${images}/positive.raw"
for case in positive tampered wrong-key; do
  driver_case "${case}" "${images}/${case}.raw" "${images}/${case}.der" "$(cat "${images}/${case}.description")"
done
mkdir /run/verity.d
cp -- "${images}/wrong-key.crt" /run/verity.d/piglor-untrusted.crt
find /run/verity.d -mindepth 1 -printf '%p\t%y\n' >cases/verity-d-planted
driver_case verity-d "${images}/wrong-key.raw" "${images}/wrong-key.der" "$(cat "${images}/wrong-key.description")"
rm -r -- /run/verity.d
journalctl --dmesg --boot --no-pager --output=cat >cases/kernel-log
# mountfsd's own log, with monotonic times, for reading each case's refusal.
journalctl --boot --no-pager --output=short-monotonic --unit=systemd-mountfsd.service >cases/mountfsd-log

# The composed provider runtime on the positive image: started as the staged
# provider binary, READY, then stopped.
mkdir daemon
positive_description="$(cat "${images}/positive.description")"
daemon_case pre-release-input "${images}/positive.raw" "${images}/positive.der" "${positive_description}" honest
daemon_case start "${images}/positive.raw" "${images}/positive.der" "${positive_description}" honest
daemon_case cpu-throttling "${images}/positive.raw" "${images}/positive.der" "${positive_description}" \
  --cpu-quota=750000 cpu-burn
daemon_case nonzero-exit "${images}/positive.raw" "${images}/positive.der" "${positive_description}" adapter-crash
daemon_case signal "${images}/positive.raw" "${images}/positive.der" "${positive_description}" terminal-watchdog
daemon_case straggler "${images}/positive.raw" "${images}/positive.der" "${positive_description}" terminal-straggler
daemon_case runtime-timeout "${images}/positive.raw" "${images}/positive.der" "${positive_description}" terminal-watchdog
daemon_case cancelled "${images}/positive.raw" "${images}/positive.der" "${positive_description}" terminal-watchdog
daemon_case provider-death "${images}/positive.raw" "${images}/positive.der" "${positive_description}" terminal-watchdog

# Observe the stop-post helper's inherited standard streams after a refused start.
terminal_i13() {
  local launcher="$1" directory unit runner input_write output_read observer_status=0
  [[ "${launcher}" =~ ^/[[:alnum:]/._-]+$ ]] || return 1
  directory="$(mktemp -d /run/piglor-i13.XXXXXX)" || return 1
  trap 'rm -r -- '"$(printf '%q' "${directory}")" EXIT
  unit="piglor-i13-${BASHPID}.service"
  mkfifo -- "${directory}/input" "${directory}/output" || return 1
  systemd-run --quiet --wait --collect --pipe --service-type=exec --unit="${unit}" \
    --property="ExecStopPost=-${launcher} terminal-hold" --property=TimeoutStopSec=60s \
    -- "${launcher}" launch-barrier 00 \
    <"${directory}/input" >"${directory}/output" 2>/dev/null &
  runner=$!
  exec {input_write}>"${directory}/input" {output_read}<"${directory}/output" || return 1
  pos-sandboxd-conformance terminal-i13 "${unit}" "${launcher}" \
    <&"${output_read}" 3>&"${input_write}" || observer_status=$?
  # The fixture's main command already has an independently verified failure.
  wait "${runner}" || true
  return "${observer_status}"
}

i13_status=0
timeout 65 "${BASH}" -c "$(declare -f terminal_i13); terminal_i13 \"\$1\"" i13 "${launcher}" \
  >terminal-i13 2>terminal-i13-stderr || i13_status=$?
printf '%s\n' "${i13_status}" >terminal-i13-status
# A timeout stops the inner shell before its EXIT trap runs, so the unit, the helper it holds and
# the directory are removed here.
systemctl kill --kill-whom=all --signal=SIGKILL 'piglor-i13-*.service' || true
systemctl stop 'piglor-i13-*.service' || true
systemctl reset-failed 'piglor-i13-*.service' || true
rm -rf -- /run/piglor-i13.* || true

# The provider conformance cases, each on its own staged installation.
mkdir provider-cases
while IFS=$'\t' read -r -u 3 id memory tasks watchdog output work attempts arguments; do
  read -r -a case_arguments <<<"${arguments}"
  provider_case "${id}" "${memory}" "${tasks}" "${watchdog}" "${output}" "${work}" "${attempts}" "${case_arguments[@]}"
done 3<"${provider_cases}"

# ADR-069 R14: the init namespace and its fallback tunnel devices, then the
# unit namespace under each value of the fallback-tunnel sysctl. The modules
# guest.nix loads are the ones that create fallback devices.
record_boot_network
for value in 0 1 2; do
  network_case "fb-${value}" "${value}"
done
restore_fb_tunnels
proc_directory_probe proc-directory

printf 'complete\n' >status
