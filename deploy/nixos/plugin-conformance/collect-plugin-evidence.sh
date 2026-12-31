# In-guest collector for hosted Plugin conformance QEMU verification.
# writeShellApplication supplies the shebang and `set -euo pipefail`.
# Writes raw evidence files under $1 and records `status` ("ok") on success.

out="$1"
mkdir -p "${out}"

smoke_img="/run/plugin-conformance-smoke.raw"
smoke_root="/run/plugin-conformance-smoke-root"
_active_work=""
_active_stage_pid=""
_active_selector_pid=""
_active_mode="none"
_active_since=0
_collector_done=0
runtime_units='pigloros-provider-runtime-*.service'

stop_active_runtime() {
  if [[ -n ${_active_selector_pid} ]]; then
    kill -TERM "${_active_selector_pid}" 2>/dev/null || true
    wait "${_active_selector_pid}" 2>/dev/null || true
    _active_selector_pid=""
  fi
  systemctl stop 'pigloros-provider-runtime-*.service' 'pigloros-provider-recovery-*.service' 2>/dev/null || true
  if [[ -n ${_active_stage_pid} ]]; then
    kill -TERM "${_active_stage_pid}" 2>/dev/null || true
    wait "${_active_stage_pid}" 2>/dev/null || true
    _active_stage_pid=""
  fi
  if [[ -n ${_active_work} ]]; then
    rm -rf -- "${_active_work}" || true
    _active_work=""
  fi
  systemd-dissect --umount "${smoke_root}" 2>/dev/null || true
  rm -rf -- "${smoke_root}" "${smoke_img}" || true
}

# Records why a hosted mode failed, before the cleanup stops the units.
record_failure_diagnostics() {
  {
    printf 'mode %s\n' "${_active_mode}"
    systemctl show "${runtime_units}" --all \
      --property=Id,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus || true
    journalctl --sync || true
    journalctl --boot --since="@${_active_since}" --no-pager --output=short-monotonic _PID=1 \
      | { grep -F 'pigloros-provider-' || true; } | tail -n 20
    journalctl --boot --since="@${_active_since}" --no-pager --output=short-monotonic \
      --unit="${runtime_units}" | tail -n 60
    local name
    for name in stage selector evaluator; do
      tail -n 20 "${out}/${name}-${_active_mode}.stderr" || true
    done
  } >"${out}/failure-diagnostics" 2>&1
}

# Waits for the runtime's reconciliation outcome. It fails as soon as the runtime reports a
# failure or is gone; the unit's start timeout bounds a runtime that does neither.
wait_for_reconciliation() {
  local active log listed
  while true; do
    # Liveness is read first, so a line written just before an exit is still seen.
    listed=1
    active="$(systemctl list-units --type=service --state=active --no-legend --plain "${runtime_units}")" \
      || listed=0
    if log="$(journalctl --boot --since="@${_active_since}" --no-pager --output=cat \
      --unit="${runtime_units}" 2>/dev/null)"; then
      if grep -q '^pos-sandboxd: restart reconciliation finished' <<<"${log}"; then
        return 0
      fi
      if grep -Eq '^pos-sandboxd: restart reconciliation (failed|could not start)' <<<"${log}"; then
        return 1
      fi
      # A failed listing does not say the runtime is gone.
      if ((listed)) && [[ -z ${active} ]]; then
        return 1
      fi
    fi
    if ! kill -0 "${_active_selector_pid}" 2>/dev/null; then
      return 1
    fi
    sleep 0.5
  done
}

on_exit() {
  if [[ ${_collector_done} -ne 1 ]]; then
    record_failure_diagnostics || true
  fi
  stop_active_runtime
  if [[ ${_collector_done} -ne 1 ]]; then
    printf 'failed\n' >"${out}/status" || true
  fi
}
trap on_exit EXIT

uname -m >"${out}/arch"
uname -r >"${out}/kernel-release"
systemctl --version >"${out}/systemd-version"
cat /proc/sys/kernel/random/boot_id >"${out}/boot-id"
cat /proc/cmdline >"${out}/proc-cmdline"
cat /proc/self/mountinfo >"${out}/mountinfo"
cat /proc/sys/net/core/fb_tunnels_only_for_init_net >"${out}/fb-tunnels-sysctl"

# Record the signed DDI root hash and digests of both static ELFs.
cp -- "${PIGLOR_PLUGIN_DDI}/root-hash.txt" "${out}/root-hash.txt"
sha256sum "${PIGLOR_PLUGIN_DDI}/adapter" "${PIGLOR_PLUGIN_DDI}/pos-plugin-worker" \
  >"${out}/binary-sha256.txt"
readelf -lW "${PIGLOR_PLUGIN_DDI}/adapter" >"${out}/adapter-phdrs.txt"
readelf -lW "${PIGLOR_PLUGIN_DDI}/pos-plugin-worker" >"${out}/worker-phdrs.txt"

# Copy the DDI off 9pfs onto tmpfs, verify and mount it read-only via kernel
# dm-verity (systemd.allow_userspace_verity=0), then run /adapter inside a
# confined transient unit (empty stdin -> wire error exit 2 with empty stdout).
cp -- "${PIGLOR_PLUGIN_DDI}/plugin-conformance.raw" "${smoke_img}"
mkdir -p "${smoke_root}"
systemd-dissect --mount --read-only \
  --image-policy=root=signed+erofs:=absent \
  "${smoke_img}" "${smoke_root}"

unit_status=0
systemd-run \
  --wait \
  --pipe \
  --unit=piglor-plugin-ddi-smoke.service \
  --property=Type=exec \
  --property=DynamicUser=yes \
  --property=NoNewPrivileges=yes \
  --property=CapabilityBoundingSet= \
  --property=AmbientCapabilities= \
  --property=PrivateNetwork=yes \
  --property=PrivateDevices=yes \
  --property=PrivateIPC=yes \
  --property=PrivateMounts=yes \
  --property=ProtectProc=invisible \
  --property=ProcSubset=pid \
  --property=MemoryMax=256M \
  --property=MemorySwapMax=0 \
  --property=TasksMax=64 \
  --property=CPUQuota=100% \
  --property=RuntimeMaxSec=57s \
  --property=LimitNOFILE=64 \
  --property=LimitFSIZE=134217728 \
  --property="RootDirectory=${smoke_root}" \
  /adapter </dev/null >"${out}/smoke-stdout" 2>"${out}/smoke-stderr" || unit_status=$?

systemd-dissect --umount "${smoke_root}"
rm -rf -- "${smoke_root}" "${smoke_img}"

printf '%s\n' "${unit_status}" >"${out}/smoke-exit-code"
if [[ ${unit_status} -ne 2 ]]; then
  printf 'unexpected /adapter smoke exit code: %s\n' "${unit_status}" >&2
  cat "${out}/smoke-stderr" >&2 || true
  exit 1
fi

run_hosted_mode() {
  local mode_name="$1" mode_code="$2"
  local fifo exports start_ms end_ms wall_ms eval_status=0 first_line=""
  _active_mode="${mode_name}"
  _active_work="$(mktemp -d)"
  fifo="${_active_work}/stage.fifo"
  exports="${_active_work}/exports"
  mkdir -p "${exports}"
  mkfifo -m 0600 "${fifo}"

  systemctl stop 'pigloros-provider-runtime-*.service' 'pigloros-provider-recovery-*.service' 2>/dev/null || true
  rm -rf -- /var/lib/pigloros /run/pigloros/sandbox \
    /run/pigloros/provider-execute.sock /run/pigloros/provider-control.sock \
    /run/pigloros/sandbox-provider.sock /run/pigloros/sandbox-selector-admin.sock \
    /run/pigloros/sandbox-selector-recovery
  install -d -m 0700 /run/pigloros /run/pigloros/sandbox \
    /run/pigloros/sandbox/registry /run/pigloros/sandbox/attempts

  "${PIGLOR_CONFORMANCE_DRIVER}" plugin-stage \
    "${PIGLOR_PLUGIN_DDI}/plugin-conformance.raw" \
    "${PIGLOR_PLUGIN_DDI}/plugin-conformance.der" \
    "$(cat "${PIGLOR_PLUGIN_DDI}/plugin-conformance.description")" \
    "${PIGLOR_PLUGIN_DDI}/adapter" \
    "${PIGLOR_SPI1}" \
    "runtime-attestation.ed25519" \
    "${PIGLOR_SANDBOXD}" \
    "${PIGLOR_EVALUATOR}" \
    "${PIGLOR_FIXTURES}" \
    "${mode_code}" \
    "${exports}" \
    <"${fifo}" >"${_active_work}/stage.out" 2>"${out}/stage-${mode_name}.stderr" &
  _active_stage_pid=$!
  exec {stage_fd}>"${fifo}"

  while [[ ! -s "${_active_work}/stage.out" ]] && kill -0 "${_active_stage_pid}" 2>/dev/null; do
    sleep 0.5
  done
  first_line="$(head -n 1 "${_active_work}/stage.out" 2>/dev/null || true)"
  if [[ ${first_line} != staged$'\t'* ]]; then
    printf 'staging failed for %s\n' "${mode_name}" >&2
    exec {stage_fd}>&-
    return 1
  fi

  _active_since="$(date +%s.%6N)"
  "${PIGLOR_ROOT_SELECTOR}" >"${out}/selector-${mode_name}.stdout" 2>"${out}/selector-${mode_name}.stderr" &
  _active_selector_pid=$!

  while [[ ! -S /run/pigloros/sandbox-provider.sock ]] && kill -0 "${_active_selector_pid}" 2>/dev/null; do
    sleep 0.5
  done
  if [[ ! -S /run/pigloros/sandbox-provider.sock ]]; then
    printf 'pos-root-selector socket did not appear for %s\n' "${mode_name}" >&2
    exec {stage_fd}>&-
    return 1
  fi

  # Wait for pos-sandboxd restart reconciliation to transition Starting -> Open.
  if ! wait_for_reconciliation; then
    printf 'pos-sandboxd did not finish reconciliation for %s\n' "${mode_name}" >&2
    exec {stage_fd}>&-
    return 1
  fi

  start_ms="$(date +%s%3N)"
  "${PIGLOR_EVALUATOR}" \
    --request "${exports}/request.cbor" \
    --bundle "${exports}/archive.cbor" \
    --trust-policy "${exports}/trust-policy.cbor" \
    --trust-policy-operator-key "$(cat "${exports}/operator-key.hex")" \
    --executor-declarations "${exports}/executors.cbor" \
    --evaluator-source "${exports}/source/pigloros-source.tar.gz" \
    --evaluator-provenance "${exports}/provenance.json" \
    --declaration-digest "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f" \
    --shared-code-audit-digest "4040404040404040404040404040404040404040404040404040404040404040" \
    --reviewer "reviewer-one" \
    --authorship-independent \
    --organizational-independent \
    >"${out}/report-${mode_name}.cbor" 2>"${out}/evaluator-${mode_name}.stderr" || eval_status=$?
  end_ms="$(date +%s%3N)"
  wall_ms=$((end_ms - start_ms))
  printf '%s\n' "${wall_ms}" >"${out}/wall-ms-${mode_name}"

  kill -TERM "${_active_selector_pid}" 2>/dev/null || true
  wait "${_active_selector_pid}" 2>/dev/null || true
  _active_selector_pid=""
  systemctl stop 'pigloros-provider-runtime-*.service' 'pigloros-provider-recovery-*.service' 2>/dev/null || true
  exec {stage_fd}>&-
  wait "${_active_stage_pid}" 2>/dev/null || true
  _active_stage_pid=""
  rm -rf -- "${_active_work}"
  _active_work=""

  if [[ ${eval_status} -ne 0 ]]; then
    printf 'pos-reference-evaluator exited %s for %s\n' "${eval_status}" "${mode_name}" >&2
    return 1
  fi

  "${PIGLOR_CONFORMANCE_DRIVER}" plugin-verify-report \
    "${out}/report-${mode_name}.cbor" \
    "${PIGLOR_FIXTURES}" \
    "${mode_code}" \
    >"${out}/report-${mode_name}.tsv"
}

run_hosted_mode local 0
run_hosted_mode air-gapped 1

_collector_done=1
printf 'ok\n' >"${out}/status"
