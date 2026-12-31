#!/usr/bin/env bash
# Boot the hosted Plugin conformance NixOS guest under QEMU on a
# GitHub-hosted runner of the guest's own architecture.
#
#   build ARCH OUT   realise the pinned guest and record its store identities
#   boot ARCH OUT    boot it once in an empty network namespace, under the
#                    accelerator that qemu_accelerator.py selects
#   seal OUT         hash every evidence file into OUT/SHA256SUMS
#
# scripts/check_plugin_conformance_qemu.py judges the result between boot and
# seal. This script records; it decides nothing beyond its own preconditions.
set -euo pipefail
shopt -s inherit_errexit

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
flake="${root}/deploy/nixos"

provenance_files=(
  .github/workflows/plugin-conformance-qemu.yml
  scripts/check_plugin_conformance_qemu.py
  scripts/test_check_plugin_conformance_qemu.py
  scripts/test_build_plugin_ddi.py
  scripts/qemu-plugin-conformance.sh
  scripts/qemu_qmp_query_kvm.py
  scripts/qemu_accelerator.py
  scripts/test_qemu_accelerator.py
  scripts/install-pinned-nix.sh
  scripts/qemu-kernel-cache.sh
  deploy/nixos/flake.nix
  deploy/nixos/flake.lock
  deploy/nixos/qemu-accelerator.nix
  deploy/nixos/modules/mountfsd-activation.nix
  deploy/nixos/rust-programs.nix
  deploy/nixos/plugin-conformance/guest.nix
  deploy/nixos/plugin-conformance/build-plugin-ddi.sh
  deploy/nixos/plugin-conformance/collect-plugin-evidence.sh
  deploy/nixos/dev-trust/root-hash-dev-test.crt
  deploy/nixos/dev-trust/root-hash-dev-test.key
  deploy/sysctl.d/60-piglor-sandbox.conf
)

usage() {
  printf 'usage: %s build|boot ARCH OUT | seal OUT\n' "$0" >&2
  exit 2
}

require_architecture() {
  case "$1" in
  x86_64 | aarch64) ;;
  *) usage ;;
  esac
  if [[ "$(uname -m)" != "$1" ]]; then
    printf 'runner architecture %s is not %s\n' "$(uname -m)" "$1" >&2
    exit 1
  fi
}

store_path() {
  jq --exit-status --raw-output --arg name "$1" '.[$name]' "$2/host/store-paths.json"
}

build() {
  local architecture="$1" out="$2" vm built ddi
  require_architecture "${architecture}"
  mkdir -p "${out}/host"
  nix flake metadata --json --no-update-lock-file "${flake}" >"${out}/host/flake-metadata.json"
  nix eval --json --no-update-lock-file "${flake}#pluginConformance.${architecture}" \
    >"${out}/host/store-paths.json"
  vm="$(store_path vm "${out}")"
  built="$(nix build --no-update-lock-file --no-link --print-build-logs --print-out-paths \
    "${flake}#nixosConfigurations.plugin-conformance-${architecture}.config.system.build.piglorPluginConformanceVm")"
  if [[ "${built}" != "${vm}" ]]; then
    printf 'built %s, expected %s\n' "${built}" "${vm}" >&2
    exit 1
  fi
  local names=(vm toplevel kernel systemd qemu ddi collector)
  local paths=() name
  for name in "${names[@]}"; do
    paths+=("$(store_path "${name}" "${out}")")
  done
  nix path-info --json --json-format 2 "${paths[@]}" >"${out}/host/path-info.json"
  ddi="$(store_path ddi "${out}")"
  cp -- "${ddi}/root-hash.txt" "${out}/host/root-hash.txt"
  sha256sum "${ddi}/adapter" "${ddi}/pos-plugin-worker" >"${out}/host/binary-sha256.txt"
  record_provenance "${out}"
}

record_provenance() {
  local out="$1" file
  {
    printf 'git-head\t%s\n' "$(git -C "${root}" rev-parse HEAD)"
    printf 'github-sha\t%s\n' "${GITHUB_SHA:?}"
    if [[ ${EVIDENCE_EVENT:?} == pull_request ]]; then
      printf 'pr-head-sha\t%s\n' "${EVIDENCE_PR_HEAD_SHA:?}"
    fi
    if [[ ${EVIDENCE_EVENT} == pull_request ]]; then
      git -C "${root}" cat-file commit HEAD | awk '/^$/ { body = 1 } !body && $1 == "parent" { print "merge-parent\t" $2 }'
    fi
    for file in "${provenance_files[@]}"; do
      printf 'file\t%s\t%s\n' "${file}" "$(sha256sum <"${root}/${file}" | cut -d' ' -f1)"
    done
  } >"${out}/host/provenance"
}

is_qemu_image() { # EXE QEMU_STORE_PATH ARCH
  [[ $1 == "$2/bin/qemu-system-$3" || $1 == "$2/bin/.qemu-system-$3-wrapped" ]]
}

process_stat() { # PID
  local stat
  stat="$(sudo cat "/proc/$1/stat" 2>/dev/null || true)"
  [[ -n ${stat} ]] || return 0
  local fields
  read -r -a fields <<<"${stat##*) }"
  printf '%s %s\n' "${fields[0]:-}" "${fields[19]:-}"
}

qemu_gone() { # PID START
  local stat
  stat="$(process_stat "$1")"
  [[ -z ${stat} || ${stat%% *} == [ZX] || ${stat#* } != "$2" ]]
}

stop_qemu() { # PID START
  qemu_gone "$1" "$2" && return 0
  sudo kill -KILL "$1" || true
  for _ in $(seq 30); do
    qemu_gone "$1" "$2" && return 0
    sleep 1
  done
  return 1
}

record_qemu() { # PID OUT
  local failed=0
  sudo cat "/proc/$1/cmdline" >"$2/host/qemu-argv" || failed=1
  sudo readlink "/proc/$1/exe" >"$2/host/qemu-exe" || failed=1
  sudo cat "/proc/$1/net/dev" >"$2/host/qemu-net-dev" || failed=1
  sudo grep '^Groups:' "/proc/$1/status" >"$2/host/qemu-groups" || failed=1
  return "${failed}"
}

write_cleanup_record() { # PID START WORK OUT
  {
    if [[ -n $1 ]] && qemu_gone "$1" "$2"; then
      printf 'qemu-process\texited\n'
    else
      printf 'qemu-process\tunobserved-or-running\n'
    fi
    if [[ ! -e $3 ]]; then
      printf 'work-directory\tremoved\n'
    else
      printf 'work-directory\tpresent\n'
    fi
  } >"$4/host/vm-cleanup"
}

finish_boot() { # LAUNCHER QEMU_PID QEMU_START OBSERVE_FAILED WORK OUT
  local status=0 stopped=0 kept=0
  wait "$1" || status=$?
  printf '%s\n' "${status}" >"$6/host/vm-exit-status" || kept=1
  tail -n 200 "$6/host/serial-console.log" || true
  if [[ -d "$5/xchg/guest" ]]; then
    rm -rf -- "$6/guest" || kept=1
    cp -R -- "$5/xchg/guest" "$6/guest" || kept=1
  fi
  if [[ -f "$6/guest/failure-diagnostics" ]]; then
    cat -- "$6/guest/failure-diagnostics" || true
  fi
  if [[ -n $2 ]]; then
    stop_qemu "$2" "$3" || stopped=1
  fi
  rm -rf -- "$5" || kept=1
  write_cleanup_record "$2" "$3" "$5" "$6"
  if [[ -z $2 || ${status} -ne 0 || $4 -ne 0 || ${stopped} -ne 0 || ${kept} -ne 0 ]]; then
    printf 'VM observation failed (QEMU PID %s, exit status %s, observation failed %s, stop failed %s, record failed %s)\n' \
      "${2:-none}" "${status}" "$4" "${stopped}" "${kept}" >&2
    return 1
  fi
}

_boot_work=""
_boot_qemu_pid=""
_boot_qemu_start=""
_boot_launcher=""

cleanup_boot() {
  if [[ -n ${_boot_qemu_pid} ]]; then
    stop_qemu "${_boot_qemu_pid}" "${_boot_qemu_start}" || true
  elif [[ -n ${_boot_launcher} ]]; then
    sudo kill -KILL "${_boot_launcher}" 2>/dev/null || true
  fi
  [[ -n ${_boot_work} ]] && rm -rf -- "${_boot_work}" || true
}

boot() {
  local architecture="$1" out="$2" runner qemu pid observe_failed=0
  _boot_work=""
  _boot_qemu_pid=""
  _boot_qemu_start=""
  _boot_launcher=""
  require_architecture "${architecture}"
  qemu="$(store_path qemu "${out}")"
  shopt -s nullglob
  local runners=("$(store_path vm "${out}")"/bin/run-*-vm)
  shopt -u nullglob
  if [[ ${#runners[@]} -ne 1 ]]; then
    printf 'expected one VM runner, found %s\n' "${#runners[@]}" >&2
    exit 1
  fi
  runner="${runners[0]}"
  _boot_work="$(mktemp -d /tmp/plugin-conformance-qemu.XXXXXXXXXX)"
  trap cleanup_boot EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  mkdir -p "${_boot_work}/xchg"
  {
    printf 'uname\t%s\n' "$(uname -srvm)"
    if [[ -e /dev/kvm ]]; then
      printf 'dev-kvm\t%s\n' "$(stat -c '%A %U %G' /dev/kvm)"
    else
      printf 'dev-kvm\tabsent\n'
    fi
  } >"${out}/host/runner"

  local accelerator group groups=(--clear-groups)
  python3 -I "${root}/scripts/qemu_accelerator.py" "${architecture}" "${EVIDENCE_EVENT:?}" \
    "$(id -u)" "$(id -g)" >"${out}/host/qemu-accelerator.json"
  cat "${out}/host/qemu-accelerator.json"
  accelerator="$(jq --exit-status --raw-output .accelerator "${out}/host/qemu-accelerator.json")"
  group="$(jq --raw-output '.group // empty' "${out}/host/qemu-accelerator.json")"
  [[ -z ${group} ]] || groups=(--groups="${group}")
  if [[ -n ${GITHUB_OUTPUT-} ]]; then
    printf 'accelerator=%s\n' "${accelerator}" >>"${GITHUB_OUTPUT}"
  fi
  if [[ -n ${GITHUB_STEP_SUMMARY-} ]]; then
    printf 'Plugin conformance guest accelerator: `%s` (`%s`)\n' "${accelerator}" \
      "$(jq --raw-output .reason "${out}/host/qemu-accelerator.json")" >>"${GITHUB_STEP_SUMMARY}"
  fi

  sudo unshare --net -- setpriv --reuid="$(id -u)" --regid="$(id -g)" "${groups[@]}" -- \
    env -i PATH="${PATH}" HOME="${HOME}" TMPDIR="${_boot_work}" USE_TMPDIR=1 \
    PIGLOR_QEMU_ACCEL="${accelerator}" \
    timeout --kill-after=60 2700 \
    bash -c 'printf "%s\n" "$$" >"$1" && exec "$2"' launcher "${_boot_work}/qemu.pid" "${runner}" \
    </dev/null >"${out}/host/serial-console.log" 2>&1 &
  _boot_launcher=$!
  for _ in $(seq 120); do
    pid="$(cat "${_boot_work}/qemu.pid" 2>/dev/null || true)"
    if [[ ${pid} =~ ^[0-9]+$ ]] && is_qemu_image "$(sudo readlink "/proc/${pid}/exe" 2>/dev/null || true)" \
      "${qemu}" "${architecture}"; then
      _boot_qemu_start="$(process_stat "${pid}")"
      if [[ ${_boot_qemu_start} =~ ^[A-Za-z]\ [0-9]+$ ]]; then
        _boot_qemu_pid="${pid}"
        _boot_qemu_start="${_boot_qemu_start#* }"
        break
      fi
    fi
    sleep 1
  done
  if [[ -n ${_boot_qemu_pid} ]]; then
    record_qemu "${_boot_qemu_pid}" "${out}" || observe_failed=1
    python3 -I "${root}/scripts/qemu_qmp_query_kvm.py" "${_boot_work}/qmp.sock" "${_boot_qemu_pid}" "${_boot_qemu_start}" \
      >"${out}/host/qemu-query-kvm.json" || observe_failed=1
  else
    {
      printf 'QEMU was not observed; launcher PID file: %s\n' "${pid:-missing}"
      if [[ ${pid} =~ ^[0-9]+$ ]]; then
        sudo ls -l "/proc/${pid}/exe" || true
        sudo cat "/proc/${pid}/comm" || true
      fi
      ps -o pid,ppid,user,stat,comm,args -u "$(id -u)" || true
    } >&2
  fi
  local rc=0
  finish_boot "${_boot_launcher}" "${_boot_qemu_pid}" "${_boot_qemu_start}" "${observe_failed}" "${_boot_work}" "${out}" || rc=$?
  trap - EXIT INT TERM
  _boot_work=""
  _boot_qemu_pid=""
  _boot_qemu_start=""
  _boot_launcher=""
  return "${rc}"
}

seal() {
  local out="$1" digest
  (
    cd "${out}"
    find . -type f ! -path ./SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS
  )
  digest="$(sha256sum "${out}/SHA256SUMS" | cut -d' ' -f1)"
  printf 'SHA256SUMS sha256 %s\n' "${digest}"
  if [[ -n ${GITHUB_STEP_SUMMARY-} ]]; then
    printf 'Plugin conformance QEMU manifest `SHA256SUMS` sha256: `%s`\n' "${digest}" >>"${GITHUB_STEP_SUMMARY}"
  fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  case "${1-}" in
  build | boot)
    [[ $# -eq 3 ]] || usage
    "$1" "$2" "$3"
    ;;
  seal)
    [[ $# -eq 2 ]] || usage
    seal "$2"
    ;;
  *) usage ;;
  esac
fi
