# In-guest collector for hosted Plugin conformance QEMU TCG verification.
# writeShellApplication supplies the shebang and `set -euo pipefail`.
# Writes raw evidence files under $1 and records `status` ("ok") on success.

out="$1"
mkdir -p "${out}"

smoke_img="/run/plugin-conformance-smoke.raw"
smoke_root="/run/plugin-conformance-smoke-root"
cleanup_smoke() {
  systemd-dissect --umount "${smoke_root}" 2>/dev/null || true
  rm -rf -- "${smoke_root}" "${smoke_img}" || true
}
trap cleanup_smoke EXIT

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

printf '%s\n' "${unit_status}" >"${out}/smoke-exit-code"
if [[ ${unit_status} -ne 2 ]]; then
  printf 'unexpected /adapter smoke exit code: %s\n' "${unit_status}" >&2
  cat "${out}/smoke-stderr" >&2 || true
  printf 'failed\n' >"${out}/status"
  exit 1
fi

printf 'ok\n' >"${out}/status"
